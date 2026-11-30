import { ArtiumError } from '../../shared/errors.js'
import { canonicalizePath } from '../policy/raw-api.js'

export const ADO_API_BODY_MAX_BYTES = 64 * 1024
const methods = ['POST', 'PATCH', 'PUT', 'DELETE']

export function normalizeAdoApiPath(path: string): string {
  if (!path || path.startsWith('/') || /[?#\\\s:]/.test(path)) throw new ArtiumError('FLAG_BLOCKED')
  return canonicalizePath(path)
}

export function checkAdoApiWrite(method: string, flags: Map<string, string>): void {
  if (!methods.includes(method) || flags.has('host') || flags.has('query')) throw new ArtiumError('FLAG_BLOCKED')
  const body = flags.get('body')
  if (body === undefined) throw new ArtiumError('FLAG_BLOCKED')
  const bytes = Buffer.byteLength(body)
  if (bytes > ADO_API_BODY_MAX_BYTES) {
    throw new ArtiumError('INVALID_INPUT', `--body is ${bytes} bytes, over the ${ADO_API_BODY_MAX_BYTES}-byte (${ADO_API_BODY_MAX_BYTES / 1024} KiB) limit.`,
      'Send a smaller JSON body, or split the change into several requests.')
  }
  try { JSON.parse(body) } catch {
    const position = invalidJsonPosition(body)
    const lines = body.slice(0, position).split(/\r\n|\r|\n/)
    throw new ArtiumError('INVALID_INPUT', `--body is not valid JSON at position ${position} (line ${lines.length} column ${lines.at(-1)!.length + 1}).`,
      `Fix the JSON at that position. In a shell, wrap the whole body in single quotes so its double quotes survive, for example --body '{"name":"value"}'.`)
  }
  if (flags.has('content-type') && !['json', 'json-patch', 'merge-patch', 'application/json', 'application/json-patch+json', 'application/merge-patch+json'].includes(flags.get('content-type')!)) {
    throw new ArtiumError('FLAG_BLOCKED')
  }
}

function invalidJsonPosition(text: string): number {
  let index = 0
  const next = (pattern: RegExp) => pattern.test(text.charAt(index)) && ++index > 0
  const skip = () => { while (next(/[ \t\n\r]/)); }
  const eat = (char: string) => { skip(); return text.charAt(index) === char && ++index > 0 }
  const word = (expected: string) => [...expected].every(char => text.charAt(index) === char && ++index > 0)
  const digits = () => { if (!next(/\d/)) return false; while (next(/\d/)); return true }
  const number = () => {
    next(/-/)
    if (!next(/0/) && !digits()) return false
    if (next(/\./) && !digits()) return false
    if (!next(/[eE]/)) return true
    next(/[+-]/)
    return digits()
  }
  const string = () => {
    index++
    for (;;) {
      if (next(/"/)) return true
      if (next(/\\/)) {
        if (next(/u/) ? ![0, 1, 2, 3].every(() => next(/[0-9a-fA-F]/)) : !next(/["\\/bfnrt]/)) return false
      } else if (!next(/[^\x00-\x1f]/)) return false
    }
  }
  const scalar = () => {
    const char = text.charAt(index)
    if (char === '"') return string()
    if (char === 't') return word('true')
    if (char === 'f') return word('false')
    if (char === 'n') return word('null')
    return number()
  }
  const closes: string[] = []
  for (;;) {
    skip()
    if (closes.at(-1) === '}') {
      if (text.charAt(index) !== '"' || !string() || !eat(':')) return index
      skip()
    }
    const char = text.charAt(index)
    if (char === '{' || char === '[') {
      index++
      const close = char === '{' ? '}' : ']'
      if (!eat(close)) { closes.push(close); continue }
    } else if (!scalar()) return index
    while (closes.length) {
      if (eat(',')) break
      if (!eat(closes.at(-1)!)) return index
      closes.pop()
    }
    if (!closes.length) { skip(); return index }
  }
}
