interface Constraint { required?: string[], not?: Constraint & { anyOf?: Constraint[] } }
type Properties = Record<string, { const?: unknown, enum?: unknown[], pattern?: string, 'x-secret'?: boolean }>
interface Condition { required?: string[], properties?: Properties }
interface Schema extends Constraint {
  oneOf?: (Constraint & { properties?: Properties })[]
  allOf?: { if?: Condition, then?: Constraint, else?: Constraint }[]
}
const selectors = ['mode', 'kind', 'auth', 'apiVersion', 'signIn']
function matches({ required = [], properties = {} }: Condition, current: Record<string, unknown>) {
  return required.every(k => current[k] != null) && Object.entries(properties).every(([k, r]) => {
    if (r.pattern && !r['x-secret']) return typeof current[k] === 'string' && new RegExp(r.pattern).test(current[k])
    if (!selectors.includes(k)) return true
    return (!Object.hasOwn(r, 'const') || current[k] === r.const) && (!r.enum || r.enum.includes(current[k]))
  })
}
export function evaluateCredentialSchema(schema: Record<string, unknown>, identity: Record<string, unknown>, configured: boolean, current: Record<string, unknown>) {
  const { required: always = [], oneOf = [], allOf = [] } = schema as Schema
  const required = new Set(always), forbidden = new Set<string>()
  const constrain = ({ required: names = [], not }: Constraint) => {
    for (const k of names) required.add(k)
    for (const r of not ? not.anyOf ?? [not] : []) if (r.required?.length === 1) forbidden.add(r.required[0]!)
  }
  for (const b of oneOf) if (matches({ properties: b.properties }, current)) constrain(b)
  for (const { if: c, then, else: otherwise } of allOf) { const ch = c && (matches(c, current) ? then : otherwise); if (ch) constrain(ch) }
  const sameIdentity = configured && Object.entries(identity).every(([k, v]) => (forbidden.has(k) ? null : current[k] ?? null) === v)
  return { required, forbidden, sameIdentity }
}
