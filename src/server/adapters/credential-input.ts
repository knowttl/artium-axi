import type { Ajv, ValidateFunction } from 'ajv'
import type { FormatName } from 'ajv-formats'

type Schema = Record<string, any>
type Format = { validate: (value: string) => boolean, normalize: ((value: string) => string) | 'none', reason: string }

export const standardCredentialFormats = Object.fromEntries(
  (['date', 'time', 'date-time', 'iso-time', 'iso-date-time', 'duration', 'uri', 'uri-reference', 'uri-template', 'url', 'email', 'hostname', 'ipv4', 'ipv6', 'regex', 'uuid', 'json-pointer', 'json-pointer-uri-fragment', 'relative-json-pointer', 'byte', 'int32', 'int64', 'float', 'double', 'password', 'binary'] as const).map(k => [k, 'none' as const]),
) as Record<FormatName, 'none'>

export function isCanonicalHttpsOrigin(value: string): boolean {
  try { const u = new URL(value); return u.protocol === 'https:' && value === u.origin && !u.username && !u.password } catch { return false }
}

function canonicalUrl(value: string, protocols: readonly string[]): string {
  if (!/^[a-z]+:\/\/[^\s\\/?#@]+\/?$/i.test(value)) return value
  try {
    const u = new URL(value)
    if (!protocols.includes(u.protocol) || !u.hostname || u.username || u.password) return value
    if (u.protocol === 'https:') return u.origin
    return `${u.protocol}//${u.hostname.toLowerCase()}${u.port && u.port !== (u.protocol === 'ldaps:' ? '636' : '389') ? `:${u.port}` : ''}`
  } catch { return value }
}

export const credentialFormats: Record<string, Format> = {
  'ado-org': { validate: v => /^[A-Za-z0-9][A-Za-z0-9-]*$/.test(v), normalize: v => /^https:\/\/dev\.azure\.com\/([A-Za-z0-9][A-Za-z0-9-]*)\/?$/i.exec(v)?.[1] ?? /^https:\/\/([A-Za-z0-9][A-Za-z0-9-]*)\.visualstudio\.com\/?$/i.exec(v)?.[1] ?? v, reason: 'must be an Azure DevOps organization name or organization-root HTTPS URL without credentials, query or API path' },
  'canonical-https-origin': { validate: isCanonicalHttpsOrigin, normalize: v => canonicalUrl(v, ['https:']), reason: 'must be an HTTPS origin without a path, query, fragment or embedded credentials' },
  'ldap-url': { validate: v => { try { const u = new URL(v); return ['ldap:', 'ldaps:'].includes(u.protocol) && !!u.hostname && !u.username && !u.password && !u.search && !u.hash && ['', '/'].includes(u.pathname) } catch { return false } }, normalize: v => canonicalUrl(v, ['ldap:', 'ldaps:']), reason: 'must be an LDAP URL without a path, query, fragment or embedded credentials' },
}

export interface InputNormalization { field: string, reason: string }
const escPtr = (s: string) => s.replaceAll('~', '~0').replaceAll('/', '~1'), unescPtr = (s: string) => s.replace(/~1/g, '/').replace(/~0/g, '~')
let nextSchemaId = 0

export class CredentialInput {
  private readonly validators = new Map<string, ValidateFunction>()
  private readonly selectorValidators = new Map<string, ValidateFunction>()
  private readonly schemaId = `urn:artium:credential-input:${++nextSchemaId}`
  private registered = false
  private _ajv: Ajv | undefined
  private readonly getAjv: () => Ajv

  constructor(private readonly schema: Schema, ajv: Ajv | (() => Ajv)) { this.getAjv = typeof ajv === 'function' ? ajv : () => ajv }

  private ensureAjv(): Ajv {
    if (!this._ajv) { this._ajv = this.getAjv(); for (const [n, f] of Object.entries(credentialFormats)) if (!this._ajv.formats[n]) this._ajv.addFormat(n, { type: 'string', validate: f.validate }) }
    if (!this.registered) { const { $id: _, id: __, ...body } = this.schema; this._ajv.addSchema({ ...body, $id: this.schemaId }, this.schemaId); this.registered = true }
    return this._ajv
  }

  get validate(): ValidateFunction { return this.validator('') }
  private validator(p: string): ValidateFunction { let v = this.validators.get(p); if (!v) this.validators.set(p, v = this.ensureAjv().compile({ $ref: `${this.schemaId}#${p}` })); return v }
  private resolve(p: string): Schema { return p.split('/').slice(1).reduce((n, k) => n?.[unescPtr(k)], this.schema) }

  normalize(value: Record<string, unknown>): { value: Record<string, unknown>, normalizations: InputNormalization[] } {
    const changes = new Map<string, { path: string[], reason: string }>()
    const visit = (input: any, ptr: string, path: string[], depth = 0): any => {
      if (depth > 64 || this.validator(ptr)(input)) return input
      const s = this.resolve(ptr); if (!s || typeof s !== 'object') return input
      if (s.$ref?.startsWith('#/')) return visit(input, s.$ref.slice(1), path, depth + 1)
      let next = input
      if (typeof input === 'string') {
        next = input.trim(); if (s.contentMediaType === 'application/x-pem-file') next = next.replaceAll('\r\n', '\n')
        const norm = s.format && credentialFormats[s.format]?.normalize; if (typeof norm === 'function') next = norm(next)
      } else if (input && typeof input === 'object') {
        next = structuredClone(input)
        for (const n of Object.keys(s.properties ?? {})) if (Object.hasOwn(next, n)) next[n] = visit(next[n], `${ptr}/properties/${escPtr(n)}`, [...path, n], depth + 1)
        if (!Array.isArray(next) && s.additionalProperties && typeof s.additionalProperties === 'object') for (const n of Object.keys(next)) if (!Object.hasOwn(s.properties ?? {}, n)) next[n] = visit(next[n], `${ptr}/additionalProperties`, [...path, n], depth + 1)
        if (Array.isArray(next) && s.items && !Array.isArray(s.items)) next = next.map((x, idx) => visit(x, `${ptr}/items`, [...path, String(idx)], depth + 1))
      }
      for (let i = 0; i < (s.allOf?.length ?? 0); i++) next = visit(next, `${ptr}/allOf/${i}`, path, depth + 1)
      if (s.if) { const b = this.validator(`${ptr}/if`)(next) ? 'then' : 'else'; if (s[b]) next = visit(next, `${ptr}/${b}`, path, depth + 1) }
      for (const kw of ['oneOf', 'anyOf']) {
        if (!s[kw] || s[kw].some((_: Schema, i: number) => this.validator(`${ptr}/${kw}/${i}`)(next))) continue
        const cands = s[kw].map((_: Schema, i: number) => visit(next, `${ptr}/${kw}/${i}`, path, depth + 1)).filter((c: unknown, i: number) => this.validator(`${ptr}/${kw}/${i}`)(c))
        const uniq = new Map(cands.map((c: unknown) => [JSON.stringify(c), c])); if (uniq.size === 1) next = [...uniq.values()][0]
      }
      if (typeof input === 'string' && next !== input && this.validator(ptr)(next)) { changes.set(JSON.stringify(path), { path, reason: next === input.trim() ? 'removed surrounding whitespace' : 'canonicalized format' }); return next }
      return typeof input === 'string' ? input : next
    }
    const normalized = visit(value, '', []) as Record<string, unknown>
    return { value: normalized, normalizations: [...changes.values()].filter(({ path }) => path.reduce((n: any, k) => n?.[k], value) !== path.reduce((n: any, k) => n?.[k], normalized)).map(({ path, reason }) => ({ field: path.join('.'), reason })) }
  }

  reasons(value: Record<string, unknown>): { path: string[], message: string }[] {
    const reasons: { path: string[], message: string }[] = [], add = (path: string[], rule: string, field = path.join('.') || 'credential') => reasons.push({ path, message: `${field} ${rule}.` })
    const fieldsIn = (ptr: string, input: any, path: string[], depth = 0): string[] => {
      if (depth > 64) return []
      const s = this.resolve(ptr); if (!s || typeof s !== 'object') return []
      const fields: string[] = s.$ref?.startsWith('#/') ? fieldsIn(s.$ref.slice(1), input, path, depth + 1) : []
      for (const n of new Set<string>([...s.required ?? [], ...Object.keys(s.properties ?? {})])) {
        if (!input || !Object.hasOwn(input, n)) continue
        const nested = s.properties?.[n] ? fieldsIn(`${ptr}/properties/${escPtr(n)}`, input[n], [...path, n], depth + 1) : []
        fields.push(...nested.length ? nested : [[...path, n].join('.')])
      }
      for (const kw of ['allOf', 'oneOf', 'anyOf']) for (let i = 0; i < (s[kw]?.length ?? 0); i++) { const c = `${ptr}/${kw}/${i}`; if (this.validator(c)(input)) fields.push(...fieldsIn(c, input, path, depth + 1)) }
      if (s.not) fields.push(...fieldsIn(`${ptr}/not`, input, path, depth + 1))
      if (s.if) { fields.push(...fieldsIn(`${ptr}/if`, input, path, depth + 1)); const b = this.validator(`${ptr}/if`)(input) ? 'then' : 'else'; if (s[b]) fields.push(...fieldsIn(`${ptr}/${b}`, input, path, depth + 1)) }
      return [...new Set(fields)]
    }
    const selectorsIn = (ptr: string, path: string[] = [], depth = 0): Map<string, string> => {
      const sels = new Map<string, string>(); if (depth > 64) return sels
      const s = this.resolve(ptr); if (!s || typeof s !== 'object') return sels
      for (const kw of ['const', 'enum', 'type']) if (s[kw] !== undefined) sels.set(JSON.stringify([path, kw]), JSON.stringify(s[kw]))
      const merge = (c: string, cp = path) => { for (const [k, r] of selectorsIn(c, cp, depth + 1)) sels.set(k, r) }
      if (s.$ref?.startsWith('#/')) merge(s.$ref.slice(1))
      for (const n of Object.keys(s.properties ?? {})) merge(`${ptr}/properties/${escPtr(n)}`, [...path, n])
      for (let i = 0; i < (s.allOf?.length ?? 0); i++) merge(`${ptr}/allOf/${i}`)
      return sels
    }
    const ruleFor = (kw: string, p: any, s: Schema): string | undefined => ({
      required: 'is required', type: `must be ${s.type}`, pattern: 'must match the required character pattern', format: credentialFormats[p.format]?.reason ?? `must match the ${p.format} format`,
      minLength: `must have a length >= ${p.limit}`, maxLength: `must have a length <= ${p.limit}`, minItems: `must contain at least ${p.limit} item${p.limit === 1 ? '' : 's'}`,
      maxItems: `must contain at most ${p.limit} item${p.limit === 1 ? '' : 's'}`, uniqueItems: 'must contain unique items', enum: 'must match an allowed choice', const: 'must match an allowed choice',
      minimum: `must be ${p.comparison} ${p.limit}`, maximum: `must be ${p.comparison} ${p.limit}`, exclusiveMinimum: `must be ${p.comparison} ${p.limit}`, exclusiveMaximum: `must be ${p.comparison} ${p.limit}`,
      additionalProperties: 'is an unsupported field', propertyNames: 'must use property names that satisfy the schema', 'false schema': 'is not permitted by the schema',
    })[kw]
    const visit = (ptr: string, input: any, path: string[], selected = false, cond = '', depth = 0): void => {
      const validate = this.validator(ptr); if (validate(input)) return
      if (depth > 64) { add(path, 'must satisfy the selected credential field combination'); return }
      const s = this.resolve(ptr), before = reasons.length
      for (const err of (validate.errors ?? []).filter(e => e.instancePath === '' && e.schemaPath.split('#').pop() === `${ptr}/${e.keyword}`)) {
        const { keyword: kw, params: p } = err, target = kw === 'required' ? [...path, p.missingProperty] : kw === 'additionalProperties' ? [...path, p.additionalProperty] : [...path]
        let rule = ruleFor(kw, p, s)
        if (kw === 'not') {
          const fields = fieldsIn(`${ptr}/not`, input, path)
          if (fields.length) { add(path, selected ? 'must satisfy the selected credential field combination' : 'must not be used in this field combination', fields.join(', ')); continue }
          rule = s.not.pattern === '\\s' ? 'must not contain whitespace' : 'must not match the excluded rule'
        }
        if (rule) add(target, cond ? (kw === 'const' && typeof s.const === 'boolean' ? `must be ${s.const} ${cond === 'url' ? 'for this URL' : `for the selected ${cond}`}` : `${rule} for the selected ${cond}`) : rule)
      }
      if (s.$ref?.startsWith('#/')) visit(s.$ref.slice(1), input, path, selected, cond, depth + 1)
      if (input && typeof input === 'object' && !Array.isArray(input)) for (const n of Object.keys(input)) {
        const child = Object.hasOwn(s.properties ?? {}, n) ? `properties/${escPtr(n)}` : typeof s.additionalProperties === 'object' ? 'additionalProperties' : undefined
        if (child) visit(`${ptr}/${child}`, input[n], [...path, n], selected, cond, depth + 1)
      }
      if (Array.isArray(input) && s.items && !Array.isArray(s.items)) input.forEach((x, idx) => visit(`${ptr}/items`, x, [...path, String(idx)], selected, cond, depth + 1))
      for (let i = 0; i < (s.allOf?.length ?? 0); i++) visit(`${ptr}/allOf/${i}`, input, path, selected, cond, depth + 1)
      if (s.if) { const b = this.validator(`${ptr}/if`)(input) ? 'then' : 'else'; if (s[b]) visit(`${ptr}/${b}`, input, path, selected, Object.keys(s.if.properties ?? {}).join(', '), depth + 1) }
      for (const kw of ['oneOf', 'anyOf']) {
        if (!s[kw]) continue
        const branches = s[kw].map((_: Schema, i: number) => `${ptr}/${kw}/${i}`) as string[], passing = branches.filter(c => this.validator(c)(input))
        if (passing.length === 1 || (kw === 'anyOf' && passing.length)) continue
        const sels = branches.map(c => selectorsIn(c)), choices = new Map<string, Set<string>>()
        for (const b of sels) for (const [k, r] of b) { if (!choices.has(k)) choices.set(k, new Set()); choices.get(k)!.add(r) }
        const cands = branches.filter((_, idx) => [...sels[idx]].every(([k, r]) => {
          if (choices.get(k)!.size < 2) return true
          const [parts, skw] = JSON.parse(k) as [string[], string], v = parts.reduce((n, name) => n?.[name], input)
          if (v === undefined) return true
          const sel = JSON.stringify([skw, r]); let fn = this.selectorValidators.get(sel)
          if (!fn) this.selectorValidators.set(sel, fn = this.ensureAjv().compile({ [skw]: JSON.parse(r) }))
          return fn(v)
        }))
        if (!passing.length && cands.length === 1) visit(cands[0], input, path, true, cond, depth + 1)
        else add(path, 'must satisfy the selected credential field combination')
      }
      if (reasons.length === before) add(path, 'must satisfy the credential schema')
    }
    visit('', value, [])
    return reasons.filter((r, i) => reasons.findIndex(o => JSON.stringify(o) === JSON.stringify(r)) === i)
  }
}
