const tagPattern = /<([a-zA-Z][^\s/>]*)((?:[^>"']|"[^"]*"|'[^']*')*?)(\s*\/?)>/g
const attributePattern = /[\s/]*([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g
const propertyPattern = /^--[\w-]+$/
const valuePattern = /^[\w\s.,%()+*/-]*$/
const allowedFunctions = new Set(['calc', 'var', 'min', 'max', 'clamp', 'translate', 'translatex', 'translatey', 'translate3d', 'scale', 'rotate'])
const unsafe = () => new Error('Inline style cannot be moved into the nonce-protected style element')

function balanced(value: string) {
  let depth = 0
  for (const ch of value) { if (ch === '(') depth++; if (ch === ')' && --depth < 0) return false }
  return depth === 0
}

function declarations(text: string) {
  return text.split(';').map(p => p.trim()).filter(Boolean).map(p => {
    const sep = p.indexOf(':'), prop = p.slice(0, sep).trim(), val = p.slice(sep + 1).trim()
    const fns = [...val.matchAll(/([\w-]+)\s*\(/g)].map(m => m[1]!.toLowerCase())
    const grid = prop === '--x-gridTemplateColumns' && val === 'repeat(auto-fit, minmax(220px, 1fr))'
    if (sep < 1 || !propertyPattern.test(prop) || !valuePattern.test(val) || !balanced(val) || /\/\*|\*\//.test(val) || !grid && fns.some(n => !allowedFunctions.has(n))) throw unsafe()
    return `${prop}:${val}`
  }).join(';')
}

export function hoistInlineStyles(html: string, nonce: string): { html: string, style: string } {
  const rules = new Map<string, number>()
  const hoisted = html.replace(tagPattern, (tag, name: string, attributes: string, end: string) => {
    let id: number | undefined
    const names: string[] = []
    const kept = attributes.replace(attributePattern, (attr, attrName: string, dbl?: string, sgl?: string, bare?: string) => {
      names.push(attrName.toLowerCase())
      if (names.at(-1) !== 'style') return attr
      const text = declarations(dbl ?? sgl ?? bare ?? '')
      if (text) { if (!rules.has(text)) rules.set(text, rules.size + 1); id = rules.get(text) }
      return ''
    })
    if (names.filter(n => n === 'style').length > 1 || names.includes('data-inline-style') || /(?<![\w-])style\s*=/i.test(kept.replace(/"[^"]*"|'[^']*'/g, ''))) throw unsafe()
    return id === undefined && kept === attributes ? tag : `<${name}${kept}${id === undefined ? '' : ` data-inline-style="${id}"`}${end}>`
  })
  const css = [...rules].map(([text, id]) => `[data-inline-style="${id}"]{${text}}`).join('')
  return { html: hoisted, style: css ? `<style nonce="${nonce}">${css}</style>` : '' }
}
