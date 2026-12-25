import { expect, test } from 'vitest'
import { html, type RawHtml } from '../src/views/html.js'
import { renderTool, type ToolProps } from '../src/views/pages-tools.js'
import { asSwitch, chk, panel, trackedForm, type Confirmation } from '../src/views/ui.js'

const confirmation: Confirmation = { title: 'Save these token settings?', action: 'Save settings', consequence: 'They apply to new tokens.' }
const form = { action: '/v1/admin/token-settings', method: 'PATCH' as const, csrf: 'CANARY-csrf', confirmation }
const aSwitch = () => asSwitch(html`<button type="submit" role="switch" aria-checked="false">Enabled</button>`)

test('a tracked form refuses a switch at type level, also nested in markup', () => {
  // @ts-expect-error A switch applies at once, so the type of a tracked form's children excludes it.
  expect(() => trackedForm({ ...form, children: aSwitch() })).toThrow('places a switch inside a tracked form')
  // @ts-expect-error The switch mark survives composition through html.
  expect(() => trackedForm({ ...form, children: html`<div>${[chk('mintingEnabled', 'Allow'), aSwitch()]}</div>` })).toThrow('places a switch inside a tracked form')
})

test('a switch hidden from the types by a wrapper is still refused when the page renders', () => {
  const wrapped: RawHtml = panel({ title: 'Settings', children: aSwitch() })
  expect(() => trackedForm({ ...form, children: wrapped })).toThrow('places a switch inside a tracked form')
})

test('a tracked form of checkboxes renders one hidden save bar with Discard and Save', () => {
  const rendered = trackedForm({ ...form, children: chk('mintingEnabled', 'Allow token creation', { bool: true, checked: true }) }).value
  expect(rendered).toMatch(/<div class="save-bar" role="region" aria-label="Unsaved changes" data-save-bar="" hidden>/)
  expect(rendered.match(/<button type="reset"[^>]*><span>Discard<\/span>/g)).toHaveLength(1)
  expect(rendered).toMatch(/<button type="submit" class="btn btn-primary btn-sm"[^>]*aria-disabled="true"[^>]*><span>Save<\/span>/)
})

test('a confirmation needs an explicit question title and verb', () => {
  const typeOnly = (): Confirmation[] => [
    // @ts-expect-error The title is required, so a control label cannot stand in for it.
    { consequence: 'Disable this tool?', action: 'Turn off' },
    // @ts-expect-error The verb is required.
    { consequence: 'Disable this tool?', title: 'Turn off Vectra?' },
    // @ts-expect-error The title is the action as a question.
    { consequence: 'Disable this tool?', title: 'Enabled', action: 'Turn off' },
  ]
  expect(typeOnly).toBeTypeOf('function')
})

test('a confirmation whose consequence repeats its title is refused, because the dialog already shows the title', () => {
  // Proposal section 2.5: the dialog title is the action as a question, and the text under it says what happens.
  expect(() => trackedForm({ ...form, confirmation: { ...confirmation, consequence: 'Save these token settings? They apply to new tokens.' }, children: chk('mintingEnabled', 'Allow') })).toThrow('repeats its title')
  expect(() => trackedForm({ ...form, children: chk('mintingEnabled', 'Allow') })).not.toThrow()
})

test('the tool switch confirmation asks to turn the tool on or off and never repeats the switch label', () => {
  const props = (enabled: boolean): ToolProps => ({
    csrf: 'CANARY-csrf', name: 'vectra-axi', api: '/v1/admin/tools/vectra-axi', product: 'Vectra', mark: 'VE', version: '0.0.0', revision: 1, enabled,
    state: { word: 'Healthy', tone: 'ok' }, writes: { word: 'Read-only', tone: 'neutral' }, checkedAt: null, setup: [], tabs: [],
    panel: { tab: 'advanced', writeState: 'writes off', vendorDecides: false, guide: '', settings: '{}' },
  })
  const dialog = (enabled: boolean) => {
    const formTag = renderTool(props(enabled)).value.match(/<form[^>]*action="\/v1\/admin\/tools\/vectra-axi"[^>]*>/)![0]
    return { title: formTag.match(/data-confirm-title="([^"]*)"/)?.[1], action: formTag.match(/data-confirm-action="([^"]*)"/)?.[1] }
  }
  expect(dialog(true)).toEqual({ title: 'Turn off Vectra?', action: 'Turn off' })
  expect(dialog(false)).toEqual({ title: 'Turn on Vectra?', action: 'Turn on' })
})
