import { parse, type DefaultTreeAdapterMap } from 'parse5'

// Reads server-rendered pages in tests with a small subset of CSS selectors: tag, #id, .class, [attr], [attr=v], [attr^=v], [attr*=v],
// :checked, :disabled, descendant and child combinators, and comma lists. Pages are read as the server sent them, before any script.

export type Node = DefaultTreeAdapterMap['element']
type Parent = DefaultTreeAdapterMap['parentNode']
interface Compound { tag?: string; id?: string; classes: string[]; attrs: { name: string; op?: '=' | '^=' | '*='; value?: string }[]; pseudo: string[] }

export const parseHtml = (html: string): Node => parse(html).childNodes.find((n): n is Node => 'tagName' in n)!
const children = (n: Parent): Node[] => (n.childNodes as unknown[]).filter((c): c is Node => typeof c === 'object' && c !== null && 'tagName' in c) as Node[]
function descendants(root: Parent, out: Node[] = []): Node[] { for (const c of children('content' in root && (root as Node).tagName === 'template' ? (root as unknown as { content: Parent }).content : root)) { out.push(c); descendants(c, out) } return out }
export const attr = (n: Node | undefined, name: string): string | null => n?.attrs.find(a => a.name === name)?.value ?? null
export const has = (n: Node | undefined, name: string): boolean => attr(n, name) !== null
export function text(n: Node | Parent | undefined | null): string {
  const walk = (x: unknown): string => typeof x === 'object' && x !== null && 'value' in x && (x as unknown as { nodeName: string }).nodeName === '#text' ? (x as { value: string }).value : typeof x === 'object' && x !== null && 'childNodes' in x ? ((x as Parent).childNodes as unknown[]).map(walk).join('') : ''
  return walk(n).replace(/\s+/g, ' ').trim()
}

function compound(source: string): Compound {
  const c: Compound = { classes: [], attrs: [], pseudo: [] }
  for (const [part] of source.matchAll(/^[a-z][\w-]*|#[\w-]+|\.[\w-]+|\[[^\]]+\]|:[\w-]+/gi)) {
    if (part.startsWith('#')) c.id = part.slice(1)
    else if (part.startsWith('.')) c.classes.push(part.slice(1))
    else if (part.startsWith('[')) { const m = /^\[([\w-]+)(?:(\^=|\*=|=)"?([^"\]]*)"?)?\]$/.exec(part)!; c.attrs.push({ name: m[1]!, op: m[2] as Compound['attrs'][number]['op'], value: m[3] }) }
    else if (part.startsWith(':')) c.pseudo.push(part.slice(1))
    else c.tag = part.toLowerCase()
  }
  return c
}
function matches(n: Node, c: Compound): boolean {
  if (c.tag && n.tagName !== c.tag) return false
  if (c.id && attr(n, 'id') !== c.id) return false
  const classes = (attr(n, 'class') ?? '').split(/\s+/)
  if (!c.classes.every(k => classes.includes(k))) return false
  for (const a of c.attrs) { const v = attr(n, a.name); if (v === null || (a.op === '=' && v !== a.value) || (a.op === '^=' && !v.startsWith(a.value!)) || (a.op === '*=' && !v.includes(a.value!))) return false }
  return c.pseudo.every(p => p === 'checked' || p === 'disabled' ? has(n, p) : false)
}
function matchesChain(n: Node, chain: { c: Compound; child: boolean }[]): boolean {
  if (!matches(n, chain.at(-1)!.c)) return false
  let i = chain.length - 2, at: Node | undefined = n, child = chain.at(-1)!.child
  while (i >= 0) {
    let p = at.parentNode as Node | null
    if (child) { if (!p || !('tagName' in p) || !matches(p, chain[i]!.c)) return false; at = p }
    else { while (p && 'tagName' in p && !matches(p, chain[i]!.c)) p = p.parentNode as Node | null; if (!p || !('tagName' in p)) return false; at = p }
    child = chain[i]!.child; i--
  }
  return true
}
// Each compound records whether it must be the direct child of the compound before it.
const chains = (selector: string) => selector.split(',').map(s => { const out: { c: Compound; child: boolean }[] = []; let child = false; for (const t of s.trim().split(/\s+/)) { if (t === '>') { child = true; continue } out.push({ c: compound(t), child }); child = false } return out })
export function $$(root: Node | Parent, selector: string): Node[] { const cs = chains(selector); return descendants(root).filter(n => cs.some(c => matchesChain(n, c))) }
export const $ = (root: Node | Parent, selector: string): Node | undefined => $$(root, selector)[0]
/** Whether `b` comes after `a` in document order. */
export function follows(root: Node, a: Node, b: Node): boolean { const all = descendants(root); return all.indexOf(b) > all.indexOf(a) }
export const contains = (outer: Node, inner: Node): boolean => descendants(outer).includes(inner)
export const byId = (root: Node, id: string): Node | undefined => $$(root, `[id=${id}]`)[0]
