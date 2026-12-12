import { ArtiumError } from '../../shared/errors.js'
import { canonicalizePath } from '../policy/raw-api.js'

export const ADO_API_BODY_MAX_BYTES = 64 * 1024
const methods = ['POST', 'PATCH', 'PUT', 'DELETE'], allowedCts = ['json', 'json-patch', 'merge-patch', 'application/json', 'application/json-patch+json', 'application/merge-patch+json']

export function normalizeAdoApiPath(path: string): string { if (!path || path.startsWith('/') || /[?#\\\s:]/.test(path)) throw new ArtiumError('FLAG_BLOCKED'); return canonicalizePath(path) }

export function checkAdoApiWrite(method: string, flags: Map<string, string>): void {
  if (!methods.includes(method) || flags.has('host') || flags.has('query') || !flags.has('body')) throw new ArtiumError('FLAG_BLOCKED')
  const body = flags.get('body')!, bytes = Buffer.byteLength(body)
  if (bytes > ADO_API_BODY_MAX_BYTES) throw new ArtiumError('INVALID_INPUT', `--body is ${bytes} bytes, over the ${ADO_API_BODY_MAX_BYTES}-byte (${ADO_API_BODY_MAX_BYTES / 1024} KiB) limit.`, 'Send a smaller JSON body, or split the change into several requests.')
  try { JSON.parse(body) } catch {
    const pos = invalidJsonPosition(body), lines = body.slice(0, pos).split(/\r\n|\r|\n/)
    throw new ArtiumError('INVALID_INPUT', `--body is not valid JSON at position ${pos} (line ${lines.length} column ${lines.at(-1)!.length + 1}).`, `Fix the JSON at that position. In a shell, wrap the whole body in single quotes so its double quotes survive, for example --body '{"name":"value"}'.`)
  }
  if (flags.has('content-type') && !allowedCts.includes(flags.get('content-type')!)) throw new ArtiumError('FLAG_BLOCKED')
}

function invalidJsonPosition(t: string): number {
  let i = 0
  const next = (p: RegExp) => p.test(t.charAt(i)) && ++i > 0, skip = () => { while (next(/[ \t\n\r]/)); }, eat = (c: string) => { skip(); return t.charAt(i) === c && ++i > 0 }
  const word = (w: string) => [...w].every(c => t.charAt(i) === c && ++i > 0), digits = () => { if (!next(/\d/)) return false; while (next(/\d/)); return true }
  const num = () => { next(/-/); if (!next(/0/) && !digits()) return false; if (next(/\./) && !digits()) return false; if (!next(/[eE]/)) return true; next(/[+-]/); return digits() }
  const str = () => { i++; for (;;) { if (next(/"/)) return true; if (next(/\\/)) { if (next(/u/) ? ![0, 1, 2, 3].every(() => next(/[0-9a-fA-F]/)) : !next(/["\\/bfnrt]/)) return false } else if (!next(/[^\x00-\x1f]/)) return false } }
  const scalar = () => { const c = t.charAt(i); return c === '"' ? str() : c === 't' ? word('true') : c === 'f' ? word('false') : c === 'n' ? word('null') : num() }
  const closes: string[] = []
  for (;;) {
    skip(); if (closes.at(-1) === '}') { if (t.charAt(i) !== '"' || !str() || !eat(':')) return i; skip() }
    const c = t.charAt(i); if (c === '{' || c === '[') { i++; const cl = c === '{' ? '}' : ']'; if (!eat(cl)) { closes.push(cl); continue } } else if (!scalar()) return i
    while (closes.length) { if (eat(',')) break; if (!eat(closes.at(-1)!)) return i; closes.pop() }
    if (!closes.length) { skip(); return i }
  }
}
