export class RawHtml {
  constructor(readonly value: string) {}
  toString() { return this.value }
}
declare const switchMark: unique symbol
export class SwitchHtml extends RawHtml { declare readonly [switchMark]: true }
export type HtmlPart = RawHtml | string | number | boolean | null | undefined | readonly HtmlPart[]
type Leaf<P, Depth extends 0[] = []> = Depth['length'] extends 4 ? never : P extends readonly (infer E)[] ? Leaf<E, [...Depth, 0]> : P
export type Tainted<P> = [Extract<Leaf<P>, SwitchHtml>] extends [never] ? RawHtml : SwitchHtml
export const containsSwitch = (p: HtmlPart): boolean => p instanceof SwitchHtml || Array.isArray(p) && p.some(containsSwitch)
const escMap: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }
export const esc = (v: string) => v.replace(/[&<>"']/g, ch => escMap[ch]!)
export const raw = (v: string) => new RawHtml(v)
const part = (p: HtmlPart): string =>
  p == null || typeof p === 'boolean' ? '' : p instanceof RawHtml ? p.value : Array.isArray(p) ? p.map(part).join('') : esc(String(p))
export function html<const V extends HtmlPart[]>(strings: TemplateStringsArray, ...values: V): Tainted<V[number]> {
  let out = strings[0]!
  for (let i = 0; i < values.length; i++) out += part(values[i]) + strings[i + 1]!
  return (values.some(containsSwitch) ? new SwitchHtml(out) : new RawHtml(out)) as Tainted<V[number]>
}
export function attrs(map?: Record<string, string | number | boolean | null | undefined>): RawHtml {
  if (!map) return new RawHtml('')
  let out = ''
  for (const [k, v] of Object.entries(map)) {
    if (v !== undefined && v !== null && v !== false) out += v === true ? ` ${k}` : ` ${k}="${esc(String(v))}"`
  }
  return new RawHtml(out)
}
export const join = (parts: readonly HtmlPart[], sep: HtmlPart = '') => new RawHtml(parts.map(part).filter(Boolean).join(part(sep)))
