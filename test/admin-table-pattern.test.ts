import { parse, type DefaultTreeAdapterMap } from 'parse5'
import { expect, test } from 'vitest'
import { html } from '../src/views/html.js'
import { asSwitch, tbl, trackedForm } from '../src/views/ui.js'

// Proposal section 2.5, Tables: below the container breakpoint every row becomes a stacked card, so every data cell carries the name of its column.

type Element = DefaultTreeAdapterMap['element']
const nodes = (node: DefaultTreeAdapterMap['node']): Element[] => [...'tagName' in node ? [node] : [], ...'childNodes' in node ? node.childNodes.flatMap(nodes) : []]
const labels = (rendered: string) => nodes(parse(rendered)).filter(e => e.tagName === 'tr' && !nodes(e).some(c => c.tagName === 'th' && c.attrs.some(a => a.name === 'scope' && a.value === 'col')))
  .map(row => row.childNodes.filter((c): c is Element => 'tagName' in c).map(c => `${c.tagName}:${c.attrs.find(a => a.name === 'data-label')?.value ?? '-'}`))

test('each data cell is labelled with its column, a cell that names its own label keeps it, and the first cell, which titles a stacked card, and the hidden Actions column get none', () => {
  const rendered = tbl('People', ['Name', { label: 'Members', cls: 'num' }, 'Status', { label: 'Actions', srOnly: true }], [
    html`<tr><th scope="row"><a class="row-link" href="/admin/users/ana">Ana</a></th><td class="num">3</td><td data-label="State">Active</td><td class="actions-cell"><button>Edit</button></td></tr>`,
    html`<tr><td>Ben &amp; Co</td><td>0</td><td>Off</td><td></td></tr>`,
  ]).value
  expect(labels(rendered)).toEqual([['th:-', 'td:Members', 'td:State', 'td:-'], ['td:-', 'td:Members', 'td:Status', 'td:-']])
})

test('a column name is written as an attribute value, never as markup', () => {
  const rendered = tbl('Odd', ['Name', 'Say "hi" <b>'], html`<tr><td>a</td><td>x</td></tr>`).value
  expect(labels(rendered)).toEqual([['td:-', 'td:Say "hi" <b>']])
  expect(rendered).not.toContain('<b>')
})

test('a table holding a switch is still refused inside a tracked form', () => {
  const table = tbl('Tools', ['Tool'], html`<tr><td>${asSwitch(html`<input type="checkbox" role="switch" />`)}</td></tr>`)
  expect(() => trackedForm({ action: '/v1/admin/tools/falcon-axi', method: 'PATCH', csrf: 'CANARY-csrf', confirmation: { title: 'Save?', action: 'Save', consequence: 'Applies at once.' }, children: table })).toThrow('places a switch inside a tracked form')
})
