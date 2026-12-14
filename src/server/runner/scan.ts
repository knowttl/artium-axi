import { decode } from '@toon-format/toon'

type OutputStream = 'stdout' | 'stderr'
export const protocolOutputFields = ['code', 'action', 'type', 'status', 'would_send', 'help', 'label']
export const protocolEnvelopeFields: Record<string, readonly string[]> = { '': protocolOutputFields, dry_run: ['action', 'type', 'status', 'would_send'] }
export interface PrivateOutput { fields: Record<string, string>; patterns: [string, string][] }
export type PublicContent = (stdout: string, stderr: string) => readonly string[]

function secretForms(secrets: readonly string[]): string[] {
  const forms = new Set<string>()
  for (const s of secrets) {
    if (!s.length) throw new Error('Secret values must be nonempty')
    const b = Buffer.from(s, 'utf8')
    forms.add(s); forms.add(b.toString('base64')); forms.add(b.toString('base64url')); forms.add(encodeURIComponent(s)); forms.add(JSON.stringify(s).slice(1, -1))
  }
  return [...forms]
}

export function privateOutput(inputs: readonly { field: string; content: string }[]): PrivateOutput {
  const fields: Record<string, string> = {}, patterns: [string, string][] = []; let total = 0
  for (const { field, content } of inputs) {
    const bytes = Buffer.byteLength(content, 'utf8'), mask = `[structured input redacted, ${bytes} bytes]`
    fields[field] ??= mask; total += bytes
    if (content.length) for (const f of secretForms([content])) patterns.push([`(?<![\\p{L}\\p{N}_])${f.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\p{L}\\p{N}_])`, mask])
  }
  if (inputs.length) fields.payload = `[structured input redacted, ${total} bytes]`
  return { fields, patterns }
}

const ARTD_PREFIX = Buffer.from('artd_'), ARTD_LEN = 48, isArtdByte = new Uint8Array(256)
for (let c = 48; c <= 122; c++) if ((c <= 57) || (c >= 65 && c <= 90) || c >= 97) isArtdByte[c] = 1
isArtdByte[45] = isArtdByte[95] = 1

export function hasDelegationToken(buf: Buffer): boolean {
  for (let pos = 0; (pos = buf.indexOf(ARTD_PREFIX, pos)) !== -1; pos += 5) {
    if (pos + ARTD_LEN > buf.length) return false
    let ok = true
    for (let i = pos + 5; i < pos + ARTD_LEN; i++) if (!isArtdByte[buf[i]]) { ok = false; break }
    if (ok) return true
  }
  return false
}

export class SecretScanner {
  readonly #patterns: Buffer[]; readonly #maxTailLen: number; readonly #valuePatterns: readonly RegExp[]; readonly #mintedSecrets: string[] = []
  readonly #tails: Record<OutputStream, Buffer> = { stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) }
  readonly #chunks: Record<OutputStream, Buffer[]> = { stdout: [], stderr: [] }
  #matched = false; #projectedBytes = 0

  constructor(private readonly secrets: readonly string[], private readonly output?: PrivateOutput, private readonly publicContent?: PublicContent) {
    this.#valuePatterns = (output?.patterns ?? []).map(([p]) => new RegExp(p, 'u'))
    this.#patterns = secretForms(secrets).map(f => Buffer.from(f, 'utf8'))
    this.#maxTailLen = publicContent ? ARTD_LEN - 1 : this.#patterns.reduce((m, p) => Math.max(m, p.length - 1), ARTD_LEN - 1)
  }
  registerSecrets(values: readonly string[]): void { this.#mintedSecrets.push(...values) }
  #scanBuffer(buf: Buffer, checkPatterns: boolean): boolean {
    if (hasDelegationToken(buf)) return true
    if (checkPatterns) for (let i = 0; i < this.#patterns.length; i++) if (buf.indexOf(this.#patterns[i]) !== -1) return true
    return false
  }
  scan(stream: OutputStream, chunk: Uint8Array): boolean {
    if (this.#matched) return true
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength)
    const check = !this.publicContent, tail = this.#tails[stream], maxTail = this.#maxTailLen
    if (buf.length > 0) {
      if (tail.length > 0) {
        const boundary = Buffer.concat([tail, buf.subarray(0, Math.min(buf.length, maxTail))])
        if (this.#scanBuffer(boundary, check)) return this.#matched = true
        if (buf.length <= maxTail) this.#tails[stream] = boundary.length <= maxTail ? boundary : boundary.subarray(boundary.length - maxTail)
        else { if (this.#scanBuffer(buf, check)) return this.#matched = true; this.#tails[stream] = Buffer.from(buf.subarray(buf.length - maxTail)) }
      } else {
        if (this.#scanBuffer(buf, check)) return this.#matched = true
        this.#tails[stream] = buf.length <= maxTail ? Buffer.from(buf) : Buffer.from(buf.subarray(buf.length - maxTail))
      }
    }
    if (this.output || this.publicContent) this.#chunks[stream].push(Buffer.from(buf))
    if (this.publicContent) { this.#projectedBytes += buf.length; return (this.#matched = this.#projectedBytes > 1024 * 1024) }
    return false
  }
  finish(): boolean {
    if (this.#matched) { this.#chunks.stdout = []; this.#chunks.stderr = []; return true }
    if (this.publicContent) {
      try {
        const vals = this.publicContent(Buffer.concat(this.#chunks.stdout).toString('utf8'), Buffer.concat(this.#chunks.stderr).toString('utf8'))
        this.#matched ||= vals.some(v => new SecretScanner([...this.secrets, ...this.#mintedSecrets]).scan('stdout', Buffer.from(v)))
      } catch { this.#matched = true }
      this.#chunks.stdout = []; this.#chunks.stderr = []; return this.#matched
    }
    const fields = this.output?.fields ?? {}, masks = new Set([...Object.values(fields), ...(this.output?.patterns ?? []).map(([, m]) => m)])
    const hasSecret = (v: unknown, key = '', depth = 0, parent = ''): boolean => {
      if (depth === 2 && parent === 'api_response' && key !== 'body') return false
      if (depth === 2 && parent === 'dry_run' && key !== 'payload' && Object.hasOwn(fields, 'raw_body')) return false
      if ((depth === 1 || (depth === 2 && parent === 'dry_run')) && protocolEnvelopeFields[parent]?.includes(key)) return false
      if ((depth > 1 || key === 'payload') && !(depth === 2 && parent === 'api_response' && key === 'body') && Object.hasOwn(fields, key)) return v !== fields[key]
      if (typeof v === 'string' || typeof v === 'number') return !masks.has(String(v)) && this.#valuePatterns.some(p => p.test(String(v)))
      if (Array.isArray(v)) return v.some(c => hasSecret(c, '', depth + 1, key))
      return v !== null && typeof v === 'object' && Object.entries(v).some(([k, c]) => hasSecret(c, k, depth + 1, key))
    }
    for (const s of ['stdout', 'stderr'] as const) {
      const chunks = this.#chunks[s]; this.#chunks[s] = []
      if (chunks.length) try { this.#matched ||= hasSecret(decode(Buffer.concat(chunks).toString('utf8'))) } catch { this.#matched = true }
    }
    return this.#matched
  }
}
