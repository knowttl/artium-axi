import assert from 'node:assert/strict'
import { once } from 'node:events'
import { inflateSync } from 'node:zlib'
import { test } from 'node:test'
import { useAdminBrowser } from './harness.mjs'

// The phase 2 closeout checks of the role editor (proposal section 8): every tool at 390px, the keyboard only, a screen reader, both themes,
// before scripts load, the contrast of every control, and the review sheet for a role of 500 people.
// Expected behaviour comes from sections 2.2 and 2.5 and from WCAG 2.2 AA: 4.5:1 for text, 3:1 for a selected-state indicator, 2.4.7 and 2.4.11 for focus.

const { browser, browserTarget, resize } = useAdminBrowser('role-editor-closeout', 'role-editor-scale')
const path = '/admin/roles/operations?show=all'
const tools = ['ado-axi', 'awx-axi', 'az-axi', 'beyondtrust-axi', 'checkpoint-axi', 'falcon-axi', 'gh-axi', 'gitea-axi', 'ha-axi', 'hybrid-axi', 'kubernetes-axi', 'ldap-axi', 'mg-axi', 'proxmox-axi', 'rest-axi', 'shodan-axi', 'ssh-axi', 'tenable-axi', 'unifi-axi', 'vectra-axi']

const helpers = `
  const q = selector => JSON.stringify(selector);
  const post = async (url, body) => { const status = await page.eval('fetch(' + q(url) + ', { method: "POST", headers: { "content-type": "application/json" }, body: ' + q(JSON.stringify(body)) + ' }).then(r => r.status)'); check(status === 200, url + ' answered ' + status); };
  const start = () => post('/test/role-access', { roleId: 'operations', tools: { 'gh-axi': { instances: { production: 'read', lab: 'read', 'eu-prod': 'read' } }, 'vectra-axi': { instances: { production: 'read' } } }, sshHosts: { 'bastion-01': { sudo: false } } });
  const hydrated = '[data-tool="gh-axi"] [data-tool-toggle]:not([hidden])';
  const theme = async name => { await page.click('.frame-controls-header form[action="/theme"] button[value="' + name + '"]'); await page.wait('html[data-theme="' + name + '"][data-astryx-theme]'); };
  const expandAll = () => page.eval(() => { for (const b of document.querySelectorAll('[data-tool-toggle][aria-expanded=false]')) b.click(); });
`

const keys = { Tab: [9, ''], Enter: [13, '\r'], Escape: [27, ''], Space: [32, ' '], ArrowRight: [39, ''] } as const

/**
 * Opens a DevTools protocol session on the open tab. It presses keys and reads the page much faster than the browser tool's run script,
 * which a walk over hundreds of tab stops needs, and it reads the accessibility tree and blocks scripts.
 */
async function devtools(url: string) {
  const socket = new WebSocket(await browserTarget(url)), pending = new Map<number, { resolve: (v: any) => void, reject: (e: Error) => void }>()
  await once(socket, 'open', { signal: AbortSignal.timeout(5000) })
  socket.addEventListener('message', event => {
    const message = JSON.parse(String(event.data)), waiting = pending.get(message.id)
    if (!waiting) return
    pending.delete(message.id)
    if (message.error) waiting.reject(new Error(message.error.message)); else waiting.resolve(message.result)
  })
  let id = 0
  const send = (method: string, params: object = {}) => new Promise<any>((resolve, reject) => { pending.set(++id, { resolve, reject }); socket.send(JSON.stringify({ id, method, params })) })
  const evaluate = async <T = unknown>(expression: string): Promise<T> => {
    const { result, exceptionDetails } = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true })
    if (exceptionDetails) throw new Error(`${expression.slice(0, 200)}: ${exceptionDetails.exception?.description ?? exceptionDetails.text}`)
    return result.value as T
  }
  const press = async (key: keyof typeof keys, shift = false) => {
    const [code, text] = keys[key], name = key === 'Space' ? ' ' : key
    await send('Input.dispatchKeyEvent', { type: text ? 'keyDown' : 'rawKeyDown', key: name, code: key, windowsVirtualKeyCode: code, text: text || undefined, modifiers: shift ? 8 : 0 })
    await send('Input.dispatchKeyEvent', { type: 'keyUp', key: name, code: key, windowsVirtualKeyCode: code, modifiers: shift ? 8 : 0 })
  }
  const until = async (condition: string, label: string, ms = 10_000) => {
    for (const end = Date.now() + ms; Date.now() < end; await new Promise(r => setTimeout(r, 25))) if (await evaluate(condition)) return
    throw new Error(`Timed out waiting for ${label}`)
  }
  /**
   * Does a step that loads another page and returns once that page has loaded. It listens for the load and asks the page nothing until then,
   * because Chrome refuses a question that a busy old page has not answered when the new page replaces it.
   */
  const load = async (go: () => Promise<unknown>, label: string) => {
    await send('Page.enable')
    let navigated = false, heard = (_event: MessageEvent) => {}, timer: NodeJS.Timeout | undefined
    try {
      const loaded = new Promise<void>((resolve, reject) => {
        heard = event => {
          const { method, params } = JSON.parse(String(event.data))
          if (method === 'Page.frameNavigated' && !params.frame.parentId) navigated = true
          else if (method === 'Page.loadEventFired' && navigated) resolve()
        }
        socket.addEventListener('message', heard)
        timer = setTimeout(() => reject(new Error(`Timed out waiting for ${label}`)), 10_000)
      })
      await Promise.all([loaded, go()])
    } finally { clearTimeout(timer); socket.removeEventListener('message', heard) }
  }
  return { send, evaluate, press, until, load, close: () => socket.close() }
}
const focusLabel = `(() => { const e = document.activeElement; return e ? (e.id ? '#' + e.id : e.name ? e.tagName.toLowerCase() + '[name="' + e.name + '"]' : e.tagName.toLowerCase() + ':' + (e.getAttribute('aria-label') ?? e.textContent.trim().slice(0, 40))) : '' })()`

interface AxNode { nodeId: string, parentId?: string, ignored: boolean, role?: { value: string }, name?: { value: string }, properties?: { name: string, value: { value: unknown } }[] }
const prop = (n: AxNode, name: string) => n.properties?.find(p => p.name === name)?.value.value

test('the role page lists every tool and fits 390px in light and dark, with every control inside the screen and the save bar never over focus', async () => {
  try {
    for (const name of ['light', 'dark']) {
      resize(1280, 900)
      browser(`${helpers}
        await start();
        await page.open(base + '${path}'); await page.wait(hydrated); await theme('${name}');
      `)
      resize(390, 844)
      browser(`${helpers}
        await page.open(base + '${path}'); await page.wait(hydrated); await expandAll();
        await page.eval(() => document.querySelector('input[name="raw.vectra-axi"]').click());
        await page.wait('[data-save-bar]:not([hidden])');
      `)
      const d = await devtools(path)
      try {
        const listed = await d.evaluate<string>(`[...document.querySelectorAll('section[data-tool]')].filter(s => !s.hidden).map(s => s.dataset.tool).sort().join(',')`)
        assert.equal(listed, tools.join(','), 'The role page does not list every tool')
        const fit = await d.evaluate<{ overflow: number, controls: number, outside: string[] }>(`(() => {
          const shown = e => e.getClientRects().length > 0 && !e.closest('[hidden]') && getComputedStyle(e).visibility !== 'hidden';
          const controls = [...document.querySelectorAll('main a[href], main button, main input:not([type=hidden]), main summary')].map(e => e.matches('.level-seg input') ? e.closest('label') : e).filter(shown);
          const outside = controls.filter(e => { const r = e.getBoundingClientRect(); return r.left < 0 || r.right > innerWidth || r.width < 1 || r.height < 1; }).map(e => e.outerHTML.slice(0, 120));
          return { overflow: document.documentElement.scrollWidth - innerWidth, controls: controls.length, outside };
        })()`)
        assert.ok(fit.overflow <= 0 && fit.outside.length === 0 && fit.controls > 300, `${name} at 390px: ${JSON.stringify(fit)}`)
        await d.evaluate(`document.querySelector('h1').tabIndex = -1, document.querySelector('h1').focus()`)
        const hidden: string[] = []
        for (let i = 0; i < 400 && await d.evaluate(`document.activeElement.id`) !== 'review-and-save'; i++) {
          await d.press('Tab')
          const hit = await d.evaluate<string | null>(`new Promise(done => requestAnimationFrame(() => {
            const e = document.activeElement, bar = document.querySelector('[data-save-bar]'); if (bar.contains(e)) return done(null);
            const target = e.matches('.level-seg input') ? e.closest('label') : e, r = target.getBoundingClientRect(), b = bar.getBoundingClientRect();
            done(r.bottom > b.top && r.top < b.bottom || r.bottom > innerHeight || r.top < 0 || r.right > innerWidth || r.left < 0 ? ${focusLabel} : null);
          }))`)
          if (hit) hidden.push(hit)
        }
        assert.equal(await d.evaluate(`document.activeElement.id`), 'review-and-save', 'Tab never reached Review and save at 390px')
        assert.deepEqual(hidden, [], `${name}: the save bar or the screen edge hides focus`)
      } finally { d.close() }
    }
  } finally { resize(1280, 900) }
})

const focusShown = `(() => {
  const e = document.activeElement, target = e.closest('.level-seg label, .astryx-text-input') ?? e, s = getComputedStyle(target), r = target.getBoundingClientRect();
  return e.matches(':focus-visible') && r.width > 0 && r.height > 0 && (s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) >= 2 || s.boxShadow !== 'none');
})()`
const inOrder = `(() => { const e = document.activeElement, last = window.closeoutLast; window.closeoutLast = e; return !last || last === e || Boolean(last.compareDocumentPosition(e) & Node.DOCUMENT_POSITION_FOLLOWING); })()`

test('with the keyboard only the administrator changes a level, raw API calls and an SSH sudo tick, reviews and saves, with focus visible, in order and held in the review', async () => {
  browser(`${helpers}
    await start();
    await page.open(base + '${path}'); await page.wait(hydrated);
  `)
  const d = await devtools(path)
  try {
    const walk = async (test: string, label: string) => {
      const passed = []
      for (let i = 0; i < 400; i++) {
        await d.press('Tab')
        const [here, shown, ordered] = await d.evaluate<[string, boolean, boolean]>(`[${focusLabel}, ${focusShown}, ${inOrder}]`)
        assert.ok(shown, `Focus is not visible on ${here}, after ${passed.slice(-3).join(', ')}`)
        assert.ok(ordered, `Tab moved focus backwards in the page to ${here}, after ${passed.at(-1)}`)
        if (await d.evaluate(test)) return
        passed.push(here)
      }
      throw new Error(`Tab never reached ${label}, passing ${passed.slice(-5).join(', ')}`)
    }
    const production = `[...document.querySelectorAll('[data-tool="gh-axi"] [data-target]')].find(r => r.querySelector('strong').textContent === 'production').querySelector('input[type=radio]')`
    await walk(`document.activeElement.matches('[data-tool="gh-axi"] [data-tool-toggle]')`, 'Show GitHub details')
    await d.press('Enter')
    assert.equal(await d.evaluate(`document.querySelector('#tool-gh-axi-body').hidden`), false, 'Enter did not open GitHub')
    await walk(`document.activeElement.name === ${production}.name`, 'the GitHub production level')
    assert.equal(await d.evaluate(`document.activeElement.value`), 'read', 'Tab did not land on the chosen level')
    await d.press('ArrowRight')
    assert.equal(await d.evaluate(`document.querySelector('input[name="' + ${production}.name + '"]:checked').value`), 'write', 'ArrowRight did not choose Read/write')
    await walk(`document.activeElement.name === 'sudo.bastion-01'`, 'sudo on bastion-01')
    await d.press('Space')
    await walk(`document.activeElement.name === 'raw.vectra-axi'`, 'Allow raw API calls on Vectra')
    await d.press('Space')
    assert.deepEqual(await d.evaluate(`[document.querySelector('[name="raw.vectra-axi"]').checked, document.querySelector('[name="sudo.bastion-01"]').checked, document.querySelector('[data-save-count]').textContent]`), [true, true, '3 unsaved changes'])
    await walk(`document.activeElement.id === 'review-and-save'`, 'Review and save')
    await d.press('Enter')
    await d.until(`document.querySelector('#sheet-review[open] [data-review-save]:enabled') !== null`, 'the review')
    const review = await d.evaluate<string>(`document.querySelector('[data-review-content]').innerText`)
    for (const text of ['3 access changes', 'GitHub production', 'Vectra raw API', 'sudo', '500 people affected'])
      assert.ok(review.includes(text), `The review does not say ${text}: ${review}`)
    // A modal dialog lets Tab leave the last control for the browser's own controls, which reads as the body here, and the next Tab comes back into the dialog.
    for (const shift of [false, true]) {
      const stops = new Set<string>()
      for (let i = 0; i < 16; i++) {
        await d.press('Tab', shift)
        const [inside, browserOwn, shown, here] = await d.evaluate<[boolean, boolean, boolean, string]>(`[document.querySelector('#sheet-review').contains(document.activeElement), document.activeElement === document.body, ${focusShown}, ${focusLabel}]`)
        assert.ok(inside || browserOwn, `${shift ? 'Shift+Tab' : 'Tab'} moved focus behind the open review to ${here}`)
        assert.ok(browserOwn || shown, `Focus is not visible on ${here} in the review`)
        if (inside) stops.add(here)
      }
      for (const control of ['a:Close', 'summary:500 people', 'button:Keep editing', 'button:Save role']) assert.ok(stops.has(control), `${shift ? 'Shift+Tab' : 'Tab'} did not reach ${control} in the review: ${[...stops].join(', ')}`)
    }
    await d.press('Escape')
    assert.deepEqual(await d.evaluate(`[document.querySelector('#sheet-review').open, document.activeElement.id]`), [false, 'review-and-save'], 'Escape did not close the review back to Review and save')
    await d.press('Enter')
    await d.until(`document.querySelector('#sheet-review[open] [data-review-save]:enabled') !== null`, 'the review again')
    for (let i = 0; i < 20 && !await d.evaluate(`document.activeElement.matches('[data-review-save]')`); i++) await d.press('Tab')
    assert.equal(await d.evaluate(`document.activeElement.textContent.trim()`), 'Save role', 'Tab did not reach Save role')
    await d.load(() => d.press('Enter'), 'the saved role')
    await d.until(`document.querySelector('.toast')?.textContent.startsWith('Operations saved') === true`, 'the saved notice')
    assert.deepEqual(await d.evaluate(`[document.querySelector('input[name="' + ${production}.name + '"]:checked').value, document.querySelector('[name="raw.vectra-axi"]').checked, document.querySelector('[name="sudo.bastion-01"]').checked, document.activeElement.tagName]`),
      ['write', true, true, 'H1'], 'The saved role does not show the three changes with focus on the heading')
  } finally { d.close() }
})

test('a review reopened before the closed one’s close event runs still shows the effect and saves', () => {
  browser(`${helpers}
    await start();
    await page.open(base + '${path}'); await page.wait(hydrated);
    await page.eval(() => document.querySelector('input[name="raw.vectra-axi"]').click());
    await page.click('#review-and-save');
    await page.wait('#sheet-review[open] [data-review-save]:enabled');
    // Escape and then Enter queued behind a busy page run in one task, before the dialog's close event.
    await page.eval(() => { document.querySelector('#sheet-review').close(); document.querySelector('#review-and-save').click(); });
    await page.wait('#sheet-review[open] [data-review-save]:enabled', 5000);
    check((await page.eval(() => document.querySelector('[data-review-content]').innerText)).includes('500 people affected'), 'The reopened review does not show the effect');
    await page.click('[data-review-save]');
    await page.wait('.toast');
    check(await page.eval(() => document.querySelector('input[name="raw.vectra-axi"]').checked), 'The save from the reopened review did not keep raw API calls');
  `)
})

test('a screen reader gets a name and role for every control, each level’s checked state, the save bar count from a live region and the review as a labelled modal dialog', async () => {
  browser(`${helpers}
    await start();
    await page.open(base + '${path}'); await page.wait(hydrated); await expandAll();
  `)
  const d = await devtools(path)
  try {
    const tree = async () => {
      const { nodes } = await d.send('Accessibility.getFullAXTree') as { nodes: AxNode[] }
      const byId = new Map(nodes.map(n => [n.nodeId, n]))
      const ancestors = (n: AxNode) => { const up: AxNode[] = []; for (let p = n.parentId && byId.get(n.parentId); p; p = p.parentId ? byId.get(p.parentId) : undefined) up.push(p); return up }
      return { nodes: nodes.filter(n => !n.ignored), ancestors }
    }
    const controls = ['button', 'link', 'radio', 'checkbox', 'searchbox', 'textbox', 'combobox', 'DisclosureTriangle', 'switch', 'tab', 'menuitem']
    const page = await tree()
    const unnamed = page.nodes.filter(n => controls.includes(n.role?.value ?? '') && !n.name?.value?.trim()).map(n => n.role?.value)
    assert.deepEqual(unnamed, [], 'Controls without an accessible name')
    const radios = page.nodes.filter(n => n.role?.value === 'radio')
    assert.ok(radios.length > 200, `Only ${radios.length} level choices are exposed`)
    const groups = new Map<string, AxNode[]>()
    for (const r of radios) {
      const up = page.ancestors(r), group = up.find(a => a.role?.value === 'group' || a.role?.value === 'radiogroup'), region = up.find(a => a.role?.value === 'region')
      assert.ok(group?.name?.value, `The level choice ${r.name?.value} is in no named group`)
      assert.ok(region?.name?.value, `The level choice ${r.name?.value} in ${group.name?.value} is in no region named for its tool`)
      assert.ok(['true', 'false'].includes(String(prop(r, 'checked'))), `${group.name?.value}: ${r.name?.value} exposes no checked state`)
      groups.set(group.nodeId, [...groups.get(group.nodeId) ?? [], r])
    }
    for (const members of groups.values()) assert.ok(members.filter(r => String(prop(r, 'checked')) === 'true').length <= 1, 'A level group exposes two checked choices')
    const exposed = (await d.evaluate<number>(`document.querySelectorAll('.level-seg input:checked').length`))
    assert.equal(radios.filter(r => String(prop(r, 'checked')) === 'true').length, exposed, 'The checked level choices in the tree differ from the page')
    for (const box of page.nodes.filter(n => n.role?.value === 'checkbox')) assert.ok(['true', 'false'].includes(String(prop(box, 'checked'))), `${box.name?.value} exposes no checked state`)
    const raw = page.nodes.find(n => n.role?.value === 'checkbox' && n.name?.value?.includes('Vectra'))
    assert.ok(raw?.name?.value?.startsWith('Allow raw API calls'), `The Vectra raw API checkbox is named ${raw?.name?.value}`)

    await d.evaluate(`(() => {
      window.closeoutAnnounced = [];
      const count = document.querySelector('[data-save-count]'), bar = document.querySelector('[data-save-bar]');
      // A live region announces a change only once it was rendered in an earlier frame, so each write records whether the bar showed at the last frame.
      let shownLastFrame = !bar.hidden;
      const frame = () => { shownLastFrame = !bar.hidden; requestAnimationFrame(frame); }; requestAnimationFrame(frame);
      new MutationObserver(() => closeoutAnnounced.push([count.textContent, shownLastFrame])).observe(count, { childList: true, characterData: true, subtree: true });
      [...document.querySelectorAll('[data-tool="gh-axi"] [data-target]')].find(r => r.querySelector('strong').textContent === 'lab').querySelector('input:checked').focus();
    })()`)
    await d.press('ArrowRight')
    await d.until(`closeoutAnnounced.length > 0`, 'the save bar count')
    await d.evaluate(`new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))`)
    assert.deepEqual(await d.evaluate(`closeoutAnnounced`), [['1 unsaved change', true]], 'The count is not written once into a live region shown in an earlier frame')
    const dirty = await tree()
    const live = dirty.nodes.find(n => prop(n, 'live') === 'polite' && dirty.ancestors(n).some(a => a.name?.value === 'Unsaved changes'))
    assert.ok(live, 'The save bar count is not a polite live region')
    assert.ok(dirty.nodes.some(n => n.role?.value === 'StaticText' && n.name?.value === '1 unsaved change' && dirty.ancestors(n).includes(live!)), 'The live region does not hold the count')
    const lab = dirty.nodes.filter(n => n.role?.value === 'radio' && String(prop(n, 'checked')) === 'true' && dirty.ancestors(n).some(a => a.name?.value === 'GitHub') && dirty.ancestors(n).some(a => a.name?.value === 'lab level'))
    assert.deepEqual(lab.map(n => n.name?.value), ['Read/write'], 'The tree does not expose the new lab level as checked')

    await d.evaluate(`document.querySelector('#review-and-save').click()`)
    await d.until(`document.querySelector('#sheet-review[open] [data-review-save]:enabled') !== null`, 'the review')
    const open = await tree()
    const dialog = open.nodes.find(n => n.role?.value === 'dialog')
    assert.equal(dialog?.name?.value, 'Review changes to Operations', 'The review is not a dialog named for the role')
    assert.equal(prop(dialog!, 'modal'), true, 'The review is not a modal dialog')
    const behind = open.nodes.filter(n => n.role?.value === 'radio')
    assert.deepEqual(behind, [], 'The level choices behind the review are still exposed')
    await d.press('Escape')
  } finally { d.close() }
})

test('before scripts load the role page reads and navigates by real links and forms, and its edit controls are disabled', async () => {
  browser(`${helpers}
    await start();
    await page.open(base + '${path}'); await page.wait(hydrated);
  `)
  const d = await devtools(path)
  try {
    await d.send('Emulation.setScriptExecutionDisabled', { value: true })
    const click = async (selector: string) => {
      const box = await d.evaluate<{ x: number, y: number } | null>(`(() => { const e = document.querySelector(${JSON.stringify(selector)}); if (!e) return null; e.scrollIntoView({ block: 'center' }); const r = e.getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`)
      assert.ok(box, `Nothing matches ${selector}`)
      for (const type of ['mousePressed', 'mouseReleased']) await d.send('Input.dispatchMouseEvent', { type, ...box, button: 'left', clickCount: 1 })
    }
    await d.load(() => d.send('Page.reload'), 'the page without scripts')
    assert.equal(await d.evaluate(`document.querySelector('[data-tool-toggle]').hidden && document.querySelector('[data-hydration-gate]').disabled`), true, 'The page hydrated with scripts blocked')
    const read = await d.evaluate<{ tools: number, levels: Record<string, string>, radios: number, enabled: string[], disabled: string[], bar: boolean, summary: string }>(`(() => {
      const shown = e => e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden';
      const row = (tool, target) => [...document.querySelectorAll('[data-tool="' + tool + '"] [data-target]')].find(r => r.querySelector('strong').textContent === target);
      const text = (tool, target) => [...row(tool, target).querySelectorAll('.level-text')].filter(shown).map(e => e.textContent).join('|');
      const edits = [...document.querySelectorAll('form[data-role-editor] input:not([type=hidden]), form[data-role-editor] button')].filter(shown);
      return { tools: [...document.querySelectorAll('section[data-tool]')].filter(shown).length,
        levels: { 'GitHub production': text('gh-axi', 'production'), 'Vectra production': text('vectra-axi', 'production'), 'Vectra lab': text('vectra-axi', 'lab'), 'SSH bastion-01': text('ssh-axi', 'bastion-01'), 'SSH build-02': text('ssh-axi', 'build-02') },
        radios: [...document.querySelectorAll('.level-seg')].filter(shown).length, enabled: edits.filter(e => !e.matches(':disabled')).map(e => e.outerHTML.slice(0, 80)),
        disabled: edits.filter(e => e.matches(':disabled')).map(e => e.name), bar: shown(document.querySelector('[data-save-bar]')),
        summary: document.querySelector('[data-tool="gh-axi"] [data-tool-summary]').textContent };
    })()`)
    assert.equal(read.tools, tools.length, 'Not every tool reads before scripts load')
    assert.deepEqual(read.levels, { 'GitHub production': 'Read only', 'Vectra production': 'Read only', 'Vectra lab': 'No access', 'SSH bastion-01': 'Read/write', 'SSH build-02': 'No access' }, 'The current levels do not read as text')
    assert.equal(read.summary, 'Read only on 3', 'The GitHub summary does not read')
    assert.equal(read.radios, 0, 'Level choices show before they work')
    assert.deepEqual(read.enabled, [], 'Edit controls look usable before scripts load')
    assert.ok(read.disabled.includes('raw.vectra-axi') && read.disabled.includes('sudo.bastion-01'), `The raw API and sudo ticks are not shown disabled: ${read.disabled.join(', ')}`)
    assert.equal(read.bar, false, 'The save bar shows before scripts load')
    const { nodes } = await d.send('Accessibility.getFullAXTree') as { nodes: AxNode[] }
    const raw = nodes.find(n => n.role?.value === 'checkbox' && n.name?.value?.includes('Vectra'))
    assert.equal(prop(raw!, 'disabled'), true, 'The raw API tick is not disabled for a screen reader')

    await d.load(() => click('form[data-role-filter] [data-show="with-access"]'), 'the With access filter')
    assert.deepEqual(await d.evaluate(`[location.search, document.querySelector('[data-tools-shown]').textContent]`), ['', `3 of ${tools.length} tools shown`], 'The With access link does not filter on the server')
    await d.evaluate(`document.querySelector('[data-tool-filter]').focus()`)
    await d.send('Input.insertText', { text: 'vec' })
    await d.load(() => click('form[data-role-filter] [data-hide-on-hydrate]'), 'the applied filter')
    assert.deepEqual(await d.evaluate(`[[...document.querySelectorAll('section[data-tool]')].filter(s => !s.hidden).map(s => s.dataset.tool).join(','), document.querySelector('[data-tools-shown]').textContent]`), ['vectra-axi', `1 of ${tools.length} tools shown`], 'Apply does not filter the tools on the server')
    await d.load(() => click('nav[aria-label="Operations sections"] a[href$="tab=people"]'), 'the People tab')
    const people = await d.evaluate<[string, number, string | null]>(`[document.querySelector('nav[aria-label="Operations sections"] [aria-current]')?.textContent.replace(/\\s+/g, ' ').trim() ?? '', document.querySelectorAll('tbody tr').length, document.querySelector('.card-flush .row-link')?.getAttribute('href')]`)
    assert.deepEqual(people, ['People 500', 25, '/admin/users/member-001'], 'The People tab does not read before scripts load')
    await d.load(() => click('a[href*="page=2"]'), 'the next people')
    assert.equal(await d.evaluate(`document.querySelector('.count-note').textContent`), 'Showing 26 to 50 of 500 people', 'Next does not page the people')
    await d.load(() => click('nav[aria-label="Operations sections"] a[href$="tab=history"]'), 'the History tab')
    assert.ok((await d.evaluate<string>(`document.querySelector('main').innerText`)).includes('Version'), 'The History tab does not read before scripts load')
  } finally {
    await d.send('Emulation.setScriptExecutionDisabled', { value: false })
    d.close()
  }
})

// WCAG 2.2 relative luminance and contrast, from sRGB channels in 0 to 255.
const luminance = ([r, g, b]: number[]) => { const c = (v: number) => { v /= 255; return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4 }; return 0.2126 * c(r!) + 0.7152 * c(g!) + 0.0722 * c(b!) }
const contrast = (a: number[], b: number[]) => { const [x, y] = [luminance(a), luminance(b)].sort((m, n) => n - m); return (x! + 0.05) / (y! + 0.05) }

/** The RGB pixels of a screenshot PNG as Chrome writes it: 8-bit RGB or RGBA, not interlaced. */
function pixels(png: Buffer) {
  let at = 8, width = 0, height = 0, channels = 0; const data: Buffer[] = []
  while (at < png.length) {
    const length = png.readUInt32BE(at), type = png.toString('ascii', at + 4, at + 8), body = png.subarray(at + 8, at + 8 + length)
    if (type === 'IHDR') { width = body.readUInt32BE(0); height = body.readUInt32BE(4); channels = body[9] === 6 ? 4 : 3; assert.ok(body[8] === 8 && [2, 6].includes(body[9]!) && body[12] === 0, 'Unexpected screenshot format') }
    if (type === 'IDAT') data.push(body)
    at += 12 + length
  }
  const raw = inflateSync(Buffer.concat(data)), stride = width * channels, out = Buffer.alloc(height * stride)
  for (let y = 0; y < height; y++) {
    const filter = raw[y * (stride + 1)]!, row = raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1))
    for (let x = 0; x < stride; x++) {
      const left = x >= channels ? out[y * stride + x - channels]! : 0, up = y ? out[(y - 1) * stride + x]! : 0, corner = x >= channels && y ? out[(y - 1) * stride + x - channels]! : 0
      const p = left + up - corner, paeth = Math.abs(p - left) <= Math.abs(p - up) && Math.abs(p - left) <= Math.abs(p - corner) ? left : Math.abs(p - up) <= Math.abs(p - corner) ? up : corner
      out[y * stride + x] = (row[x]! + [0, left, up, (left + up) >> 1, paeth][filter]!) & 255
    }
  }
  return (x: number, y: number) => [...out.subarray(y * stride + x * channels, y * stride + x * channels + 3)]
}

// Every colour is resolved by painting it on a canvas, and each background is composited from the element up to the page.
const measure = `(() => {
  const paint = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
  const rgba = colour => { paint.clearRect(0, 0, 1, 1); paint.fillStyle = 'rgba(0, 0, 0, 0)'; paint.fillStyle = colour; paint.fillRect(0, 0, 1, 1); const [r, g, b, a] = paint.getImageData(0, 0, 1, 1).data; return [r, g, b, a / 255]; };
  const over = ([r, g, b, a], [R, G, B]) => [r * a + R * (1 - a), g * a + G * (1 - a), b * a + B * (1 - a)];
  const behind = e => { const layers = []; for (let n = e; n; n = n.parentElement) layers.push(rgba(getComputedStyle(n).backgroundColor)); return layers.reverse().reduce((under, layer) => over(layer, under), [255, 255, 255].map((v, i) => getComputedStyle(document.documentElement).colorScheme === 'dark' ? 0 : v)); };
  const lum = ([r, g, b]) => { const c = v => { v /= 255; return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }; return 0.2126 * c(r) + 0.7152 * c(g) + 0.0722 * c(b); };
  const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((m, n) => n - m); return Math.round((x + 0.05) / (y + 0.05) * 100) / 100; };
  const shown = e => e.getClientRects().length > 0 && !e.closest('[hidden]') && getComputedStyle(e).visibility !== 'hidden';
  const name = e => (e.getAttribute('aria-label') || e.textContent.trim() || e.getAttribute('placeholder') || e.name || e.tagName).replace(/\\s+/g, ' ').slice(0, 50);
  const scope = [document.querySelector('main'), document.querySelector('dialog[open]')].filter(Boolean);
  const controls = scope.flatMap(s => [...s.querySelectorAll('a[href], button, summary, input[type=search], .level-seg label')]).filter(shown).filter(e => !e.matches(':disabled, [aria-disabled=true]') && !e.closest(':disabled'));
  const text = [], selected = [];
  for (const e of controls) {
    const s = getComputedStyle(e), bg = behind(e), fg = over(rgba(s.color), bg);
    const words = e.matches('input') ? e.value : [...e.childNodes].some(n => n.nodeType === 3 && n.textContent.trim()) || e.querySelector('span:not(.sr-only), strong') ? e.innerText.trim() : '';
    if (words) text.push({ control: name(e), ratio: ratio(fg, bg), need: 4.5 });
    else if (e.querySelector('svg')) text.push({ control: name(e) + ' (icon)', ratio: ratio(fg, bg), need: 3 });
    if (e.matches('input[type=search]')) text.push({ control: name(e) + ' (placeholder)', ratio: ratio(over(rgba(getComputedStyle(e, '::placeholder').color), bg), bg), need: 4.5 });
    if (e.matches('.level-seg label:has(input:checked), [aria-current]')) {
      const around = behind(e.parentElement), fill = behind(e);
      const edges = ['Top', 'Right', 'Bottom', 'Left'].filter(side => parseFloat(s['border' + side + 'Width']) > 0 && s['border' + side + 'Style'] !== 'none').map(side => ratio(over(rgba(s['border' + side + 'Color']), bg), around));
      const insets = s.boxShadow.split(/,(?![^(]*\\))/).filter(shadow => shadow.includes('inset')).map(shadow => ratio(over(rgba(shadow.match(/(rgba?|oklch|color)\\([^)]*\\)|#[0-9a-f]+/i)[0]), bg), around));
      selected.push({ control: name(e) + (e.matches('[aria-current=page]') ? ' (current tab)' : ' (selected)'), ratio: Math.max(...edges, ...insets, ratio(fill, around)), need: 3 });
    }
  }
  return { text, selected, controls: controls.length };
})()`

test('every control on the role page and its review meets WCAG AA contrast in light and dark, for text and for the selected state', async () => {
  const lowest: Record<string, string> = {}
  for (const name of ['light', 'dark']) {
    browser(`${helpers}
      await start();
      await page.open(base + '${path}'); await page.wait(hydrated); await theme('${name}'); await page.wait(hydrated); await expandAll();
      await page.eval(() => document.querySelector('input[name="raw.vectra-axi"]').click());
      await page.wait('[data-save-bar]:not([hidden])');
    `)
    const d = await devtools(path)
    try {
      const page = await d.evaluate<{ text: { control: string, ratio: number, need: number }[], selected: { control: string, ratio: number, need: number }[], controls: number }>(measure)
      const box = async (selector: string) => {
        const r = await d.evaluate<{ x: number, y: number, width: number, height: number }>(`(() => { const e = document.querySelector(${JSON.stringify(selector)}); e.scrollIntoView({ block: 'center' }); const r = e.getBoundingClientRect(); return { x: r.left + scrollX - 4, y: r.top + scrollY - 4, width: r.width + 8, height: r.height + 8 }; })()`)
        const { data } = await d.send('Page.captureScreenshot', { format: 'png', clip: { ...r, scale: 1 } }), at = pixels(Buffer.from(data, 'base64')), back = at(1, 1)
        let best = 0
        for (let y = 4; y < Math.floor(r.height) - 4; y++) for (let x = 4; x < Math.floor(r.width) - 4; x++) best = Math.max(best, contrast(at(x, y), back))
        return Math.round(best * 100) / 100
      }
      const ticks = [{ control: 'Allow raw API calls on Vectra (checked)', ratio: await box('input[name="raw.vectra-axi"]'), need: 3 }, { control: 'sudo on bastion-01 (unchecked)', ratio: await box('input[name="sudo.bastion-01"]'), need: 3 }]
      await d.evaluate(`document.querySelector('#review-and-save').click()`)
      await d.until(`document.querySelector('#sheet-review[open] [data-review-save]:enabled') !== null`, 'the review')
      const sheet = await d.evaluate<typeof page>(measure)
      await d.press('Escape')
      const all = [...page.text, ...page.selected, ...ticks, ...sheet.text]
      const unique = [...new Map(all.map(t => [`${t.control}|${t.need}`, t])).values()]
      assert.ok(page.controls > 300 && sheet.controls > page.controls, `${name}: only ${page.controls} controls measured`)
      assert.ok(page.selected.length >= tools.length * 4, `${name}: only ${page.selected.length} selected states measured`)
      assert.deepEqual(unique.filter(t => t.ratio < t.need), [], `${name}: controls below WCAG AA`)
      const tab = unique.find(t => t.control.endsWith('(current tab)'))
      assert.ok(tab, `${name}: the current tab was not measured`)
      const min = (list: typeof all) => list.reduce((a, b) => a.ratio <= b.ratio ? a : b)
      lowest[name] = `text ${JSON.stringify(min(unique.filter(t => t.need === 4.5)))}, non-text ${JSON.stringify(min(unique.filter(t => t.need === 3)))}, current tab ${tab.ratio}`
    } finally { d.close() }
  }
  console.log(`lowest contrast: ${JSON.stringify(lowest)}`)
})

test('the review for a change to a role of 500 people opens with the count and every name quickly at 390px, scrolls, and never freezes the page', async () => {
  try {
    resize(390, 844)
    browser(`${helpers}
      await start();
      await page.open(base + '${path}'); await page.wait(hydrated);
    `)
    const d = await devtools(path)
    try {
      await d.evaluate(`(() => {
        window.closeoutLongest = 0;
        new PerformanceObserver(list => { for (const e of list.getEntries()) closeoutLongest = Math.max(closeoutLongest, e.duration); }).observe({ type: 'longtask' });
        const send = window.fetch.bind(window);
        window.fetch = (url, options) => { if (String(url).endsWith('/access/preview/put')) window.closeoutPreview = { url: String(url), body: options.body }; return send(url, options); };
        document.querySelector('[data-tool="gh-axi"] [data-tool-toggle]').click();
        [...document.querySelectorAll('[data-tool="gh-axi"] [data-target]')].find(r => r.querySelector('strong').textContent === 'production').querySelector('input[value=write]').click();
        const content = document.querySelector('[data-review-content]');
        new MutationObserver(() => { if (!window.closeoutShown && content.querySelectorAll('.effect-people li').length === 500) window.closeoutShown = performance.now(); }).observe(content, { childList: true, subtree: true });
        window.closeoutStart = performance.now();
        document.querySelector('#review-and-save').click();
      })()`)
      await d.until(`window.closeoutShown !== undefined`, 'the 500 people in the review', 15_000)
      const opened = await d.evaluate<{ ms: number, heading: string, summary: string, first: string, last: string }>(`({ ms: closeoutShown - closeoutStart, heading: [...document.querySelectorAll('[data-review-content] h3')].map(h => h.textContent).join('|'),
        summary: document.querySelector('[data-review-content] .effect-group summary').textContent, first: document.querySelector('.effect-people li').textContent, last: document.querySelector('.effect-people li:last-child').textContent })`)
      assert.ok(opened.heading.includes('500 people affected') && opened.summary === '500 people', `The review does not count 500 people: ${JSON.stringify(opened)}`)
      assert.deepEqual([opened.first, opened.last], ['Synthetic Member 001 member-001', 'Synthetic Member 500 member-500'], 'The review does not list every person')
      await d.evaluate(`document.querySelector('[data-review-content] .effect-group summary').click()`)
      const frame = await d.evaluate<number>(`new Promise(done => { const t = performance.now(); requestAnimationFrame(() => requestAnimationFrame(() => done(performance.now() - t))); })`)
      const scroll = await d.evaluate<{ overflow: number, sheet: [number, number], scroller: boolean, lastShown: boolean, saveShown: boolean }>(`(async () => {
        const dialog = document.querySelector('#sheet-review'), r = dialog.getBoundingClientRect();
        const scroller = [dialog, ...dialog.querySelectorAll('*')].find(e => e.scrollHeight > e.clientHeight + 1 && ['auto', 'scroll'].includes(getComputedStyle(e).overflowY));
        if (scroller) scroller.scrollTop = scroller.scrollHeight;
        await new Promise(done => requestAnimationFrame(done));
        const visible = e => { const b = e.getBoundingClientRect(); return b.top >= 0 && b.bottom <= innerHeight && b.left >= 0 && b.right <= innerWidth; };
        return { overflow: document.documentElement.scrollWidth - innerWidth, sheet: [r.left, r.right], scroller: Boolean(scroller), lastShown: visible(document.querySelector('.effect-people li:last-child')), saveShown: visible(document.querySelector('[data-review-save]')) };
      })()`)
      assert.ok(scroll.overflow <= 0 && scroll.sheet[0] >= 0 && scroll.sheet[1] <= 390, `The review overflows 390px: ${JSON.stringify(scroll)}`)
      assert.ok(scroll.scroller && scroll.lastShown && scroll.saveShown, `The review does not scroll to the last person with Save role in view: ${JSON.stringify(scroll)}`)
      const server = await d.evaluate<number[]>(`(async () => {
        const times = [];
        for (let i = 0; i < 5; i++) { const t = performance.now(), r = await fetch(closeoutPreview.url, { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: closeoutPreview.body }); const effect = await r.json(); if (effect.peopleAffected !== 500) throw new Error('The preview counts ' + effect.peopleAffected); times.push(Math.round(performance.now() - t)); }
        return times.sort((a, b) => a - b);
      })()`)
      const longest = await d.evaluate<number>(`closeoutLongest`)
      console.log(`500 people: review shown in ${Math.round(opened.ms)} ms, longest task ${Math.round(longest)} ms, frame after opening the list ${Math.round(frame)} ms, preview route ${server.join(', ')} ms`)
      // Measured on the development host at about 150 ms to show the review, no task over 50 ms, 30 ms for the frame and 100 ms for the route.
      // The bounds keep the review inside the one second that keeps an administrator's flow, and any one task and frame inside the 200 ms a response to input may take, with room for a loaded machine.
      assert.ok(opened.ms < 1000, `The review took ${opened.ms} ms to show 500 people`)
      assert.ok(longest < 200 && frame < 200, `The page froze: longest task ${longest} ms, frame ${frame} ms`)
      assert.ok(server[2]! < 500, `The preview route takes ${server[2]} ms for 500 people`)
      await d.press('Escape')
    } finally { d.close() }
  } finally { resize(1280, 900) }
})
