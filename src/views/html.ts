export class RawHtml {
  constructor(readonly value: string) {}
  toString() { return this.value }
}
export type HtmlPart = RawHtml | string | number | boolean | null | undefined | readonly HtmlPart[]
const escMap: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }
export const esc = (v: string) => v.replace(/[&<>"']/g, ch => escMap[ch]!)
export const raw = (v: string) => new RawHtml(v)
const part = (p: HtmlPart): string =>
  p == null || typeof p === 'boolean' ? '' : p instanceof RawHtml ? p.value : Array.isArray(p) ? p.map(part).join('') : esc(String(p))
export function html(strings: TemplateStringsArray, ...values: HtmlPart[]): RawHtml {
  let out = strings[0]!
  for (let i = 0; i < values.length; i++) out += part(values[i]) + strings[i + 1]!
  return new RawHtml(out)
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
