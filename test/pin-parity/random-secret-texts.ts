import type { Canary, Chunk } from './hidden-fields.js'

// Vendor texts that mix secret-looking forms in random order, from a seed, so two tool versions can be compared on the same texts.

/** A chunk whose body also holds `control`, an ordinary value every surface has to print. */
export type ControlledChunk = Chunk & { control: string }

const names = ['password', 'passwd', 'passphrase', 'secret', 'client_secret', 'token', 'access_token', 'refresh_token', 'api_key', 'apikey', 'x-api-key', 'private_key', 'secret_key', 'access_key', 'AccountKey', 'SharedAccessKey',
  'sig', 'Authorization', 'authorization', 'Cookie', 'session', 'DB_PASSWORD', 'AWS_SECRET_ACCESS_KEY', 'uninstall_token', 'next_token', 'key', 'name', 'value', 'user', 'note']
const separators = ['=', ': ', ':', ' = ', '= ', '":"', '": "', "='", '="', "': '", ' ']
const schemes = ['Bearer ', 'bearer ', 'Basic ', 'Digest username=', 'token ', 'ApiKey ', '']
const joints = [' ', ', ', '; ', '&', '\n', '\r\n ', '\t', '"', "'", '"} {"', '","', ' | ', ')', '(', '#', '?', '\\"', ' and ', '']
const closers = ['', '', '"', "'", ',', ';', '\\"', '}', ' ']

/** A small repeatable generator (mulberry32). */
function seeded(seed: number): () => number {
  let state = seed >>> 0
  return () => { state = (state + 0x6D2B79F5) >>> 0; let t = state; t = Math.imul(t ^ t >>> 15, t | 1); t ^= t + Math.imul(t ^ t >>> 7, t | 61); return ((t ^ t >>> 14) >>> 0) / 4294967296 }
}

/** `count` texts in chunks of `size`, each text with its own values. */
export function randomSecretTexts(seed: number, count: number, size: number): ControlledChunk[] {
  const random = seeded(seed), pick = <T>(list: readonly T[]): T => list[Math.floor(random() * list.length)]!
  const chunks: ControlledChunk[] = []
  let n = 0
  for (let start = 0; start < count; start += size) {
    const canaries: Canary[] = [], body: Record<string, unknown> = {}, control = `Rcontrol${start / size}visible`
    // Both ends of a value are counted, so a value that is only partly hidden is seen too.
    const value = () => {
      const id = (n++).toString(36).padStart(5, '0'), ends = [`R${id}q`, `W${id}q`] as const
      canaries.push(...ends.map(end => ({ key: `chunk ${start / size}`, type: 'text', value: end })))
      return ends.join(pick(['', '-', '.', '/', '+', '_', ' ', '%2F', '@']))
    }
    const piece = (): string => {
      const name = pick(names)
      switch (Math.floor(random() * 7)) {
        case 0: return `${name}${pick(separators)}${value()}${pick(closers)}`
        case 1: return `${pick(['Authorization', 'authorization', 'proxy-authorization'])}${pick([': ', ':', '=', '": "', ':\r\n '])}${pick(schemes)}${value()}${pick(closers)}`
        case 2: return `https://${pick(['', `user:${value()}@`, `${value()}@`])}synthetic.invalid/${pick(['', 'path/', `${name}/`])}?${name}=${value()}&${pick(names)}=${value()}${pick(['', `#${pick(names)}=${value()}`, `#${value()}`])}`
        case 3: return JSON.stringify({ [name]: value(), [pick(names)]: pick([value(), { value: value() }, [value()], null]) })
        case 4: return `AccountName=synthetic;AccountKey=${value()}==;${pick(['sig', 'SharedAccessSignature'])}=${value()}${pick(closers)}`
        case 5: return `{"key"${pick([':', ': '])}"${name}","value":"${value()}"${pick(['}', ''])}`
        default: return `${pick(['--', '-', ''])}${name}${pick(['=', ' '])}${pick(['"', "'", ''])}${value()} ${value()}${pick(['"', "'", ''])}`
      }
    }
    for (let i = start; i < Math.min(count, start + size); i++) {
      let line = ''
      for (let k = 1 + Math.floor(random() * 5); k > 0; k--) line += piece() + pick(joints)
      body[`text_${i}`] = random() < 0.2 ? JSON.stringify({ message: line }) : line
    }
    body.synthetic_control = control
    chunks.push({ body, canaries, control })
  }
  return chunks
}
