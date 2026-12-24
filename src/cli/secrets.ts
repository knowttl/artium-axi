import { closeSync, constants, createReadStream, fstatSync, openSync, readSync } from 'node:fs'
import { ArtiumError } from '../shared/errors.js'
import { SecretScanner } from '../server/runner/scan.js'

export const DEFAULT_SECRET_MAX_BYTES = 64 * 1024
export const PEM_SECRET_MAX_BYTES = 256 * 1024
export const DEFAULT_STDIN_TIMEOUT_MS = 5_000

export interface SecretFieldSpec {
  name: string
  label?: string
  required?: boolean
  type?: 'string' | 'object'
  pem?: boolean
  /** Another name for the same secret, so only one of the two can be supplied. */
  aliasOf?: string
}

export interface SecretInputOptions {
  secretFiles?: readonly string[]
  secretsJsonFile?: string
  secretStdin?: string
  secretsJsonStdin?: boolean
  secretFds?: readonly string[]
  promptSecrets?: boolean
  rawSecret?: boolean
  ownerUid?: number
  stdinTimeoutMs?: number
  stdin?: NodeJS.ReadableStream & { isTTY?: boolean, setRawMode?: (mode: boolean) => void, pause?: () => void, resume?: () => void }
  stderr?: NodeJS.WritableStream & { isTTY?: boolean }
}

export interface ReadSecretsResult {
  values: Record<string, unknown>
  rawSecrets: string[]
}

const allowedSecretTransportFlags = new Set([
  '--secret-file',
  '--secrets-json-file',
  '--secret-stdin',
  '--secrets-json-stdin',
  '--secret-fd',
  '--prompt-secrets',
  '--raw-secret',
  '--password-file',
  '--password-stdin',
  '--token-stdin',
  '--token-fd',
  '--browser-secret-intake',
  '--reset-password',
])

const staticSecretFlags = new Set([
  '--password',
  '--new-password',
  '--current-password',
  '--temporary-password',
  '--secret',
  '--client-secret',
  '--api-key',
  '--apikey',
  '--token',
  '--access-token',
  '--refresh-token',
  '--private-key',
  '--passphrase',
  '--pem',
  '--certificate-pem',
  '--auth',
])

const staticSecretKeys = new Set([
  'password',
  'newpassword',
  'currentpassword',
  'temporarypassword',
  'secret',
  'clientsecret',
  'apikey',
  'token',
  'accesstoken',
  'refreshtoken',
  'privatekey',
  'passphrase',
  'pem',
  'certificatepem',
])

const secretFlagPattern = /(?:password|secret|token|apikey|api-key|private-key|passphrase|pem)/i
const secretKeyPattern = /(?:password|secret|apikey|api_key|privatekey|private_key|passphrase|certificatepem|certificate_pem|accesstoken|access_token|refreshtoken|refresh_token|apitoken|api_token|bearertoken|bearer_token)$/i

function normalizeKey(key: string): string {
  return key.replace(/[-_]/g, '').toLowerCase()
}

export function isSecretKeyName(key: string, extraSecretKeys?: readonly string[]): boolean {
  const normalized = normalizeKey(key)
  if (staticSecretKeys.has(normalized)) return true
  if (extraSecretKeys?.some(extra => extra === key || normalizeKey(extra) === normalized)) return true
  return secretKeyPattern.test(key)
}

/** The name of a refused secret field as a message shows it. Only a well-known name is shown, because a secret can be typed as the name. */
export const shownSecretKey = (key: string): string => staticSecretKeys.has(normalizeKey(key)) ? ` ${JSON.stringify(key)}` : ''

export function rejectArgvSecrets(args: readonly string[], extraSecretKeys?: readonly string[]): void {
  for (let index = 0; index < args.length; index++) {
    const token = args[index]
    if (!token.startsWith('-')) continue
    const eq = token.indexOf('=')
    const flagName = eq >= 0 ? token.slice(0, eq) : token
    if (flagName === '--field') {
      const assignment = eq >= 0 ? token.slice(eq + 1) : args[index + 1]
      if (assignment !== undefined) {
        const sep = assignment.indexOf('=')
        const key = sep >= 0 ? assignment.slice(0, sep) : assignment
        if (key && isSecretKeyName(key, extraSecretKeys)) {
          throw new ArtiumError(
            'INVALID_INPUT',
            `Inline secret value for --field${shownSecretKey(key)} is refused.`,
            'Pass secrets via --secret-file, --secrets-json-file, --secret-stdin, --secret-fd, or --prompt-secrets.',
          )
        }
      }
      if (eq < 0) index++
      continue
    }
    if (allowedSecretTransportFlags.has(flagName)) continue
    const lowered = flagName.toLowerCase()
    const stripped = lowered.replace(/^--+/, '')
    if (staticSecretFlags.has(lowered)
      || secretFlagPattern.test(stripped)
      || extraSecretKeys?.some(key => normalizeKey(key) === normalizeKey(stripped))) {
      throw new ArtiumError(
        'INVALID_INPUT',
        `Inline secret flag ${JSON.stringify(flagName)} is refused.`,
        'Pass secrets via --secret-file, --secrets-json-file, --secret-stdin, --secret-fd, or --prompt-secrets.',
      )
    }
  }
}

function trimTrailingNewline(value: string, raw?: boolean): string {
  return raw ? value : value.replace(/\r?\n$/, '')
}

function readBoundedFromFdSync(fd: number, maxBytes: number): Buffer {
  const chunks: Buffer[] = []
  let total = 0
  const chunk = Buffer.allocUnsafe(8192)
  while (true) {
    const read = readSync(fd, chunk, 0, chunk.length, null)
    if (read === 0) break
    total += read
    if (total > maxBytes) {
      throw new ArtiumError('INVALID_INPUT', `Secret input exceeds maximum size of ${maxBytes} bytes.`, 'Provide a smaller secret value.')
    }
    chunks.push(Buffer.from(chunk.subarray(0, read)))
  }
  return Buffer.concat(chunks, total)
}

export function readPrivateSecretFile(
  path: string,
  options: { maxBytes?: number, raw?: boolean, ownerUid?: number } = {},
): string {
  if (!path) {
    throw new ArtiumError('INVALID_INPUT', 'Secret file path is required.', 'Provide a regular private file owned by you with mode 0600.')
  }
  const maxBytes = options.maxBytes ?? DEFAULT_SECRET_MAX_BYTES
  let fd: number
  try {
    const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)
    fd = openSync(path, flags)
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    if (code === 'ELOOP') {
      throw new ArtiumError('INVALID_INPUT', 'Secret file must not be a symbolic link.', 'Provide a regular private file owned by you with mode 0600.')
    }
    if (code === 'ENXIO') {
      throw new ArtiumError('INVALID_INPUT', 'Secret file must be a regular file.', 'Provide a regular private file owned by you with mode 0600.')
    }
    throw new ArtiumError('INVALID_INPUT', 'Secret file is missing or unreadable.', 'Provide an existing regular private file owned by you with mode 0600.')
  }
  try {
    const stat = fstatSync(fd)
    if (!stat.isFile()) {
      throw new ArtiumError('INVALID_INPUT', 'Secret file must be a regular file.', 'Provide a regular private file owned by you with mode 0600.')
    }
    if (process.platform !== 'win32') {
      const expectedUid = options.ownerUid ?? process.getuid?.()
      if (expectedUid !== undefined && stat.uid !== expectedUid) {
        throw new ArtiumError('INVALID_INPUT', 'Secret file must be owned by the current user.', 'Use a regular file owned by you with mode 0600.')
      }
      if ((stat.mode & 0o077) !== 0) {
        throw new ArtiumError('INVALID_INPUT', 'Secret file must have mode 0600 or stricter (no group or other permissions).', 'Run chmod 0600 on the secret file and retry.')
      }
    }
    if (stat.size > maxBytes) {
      throw new ArtiumError('INVALID_INPUT', `Secret file exceeds maximum size of ${maxBytes} bytes.`, 'Provide a smaller secret file.')
    }
    const content = readBoundedFromFdSync(fd, maxBytes).toString('utf8')
    return trimTrailingNewline(content, options.raw)
  } finally {
    closeSync(fd)
  }
}

export async function readSecretFromStream(
  stream: NodeJS.ReadableStream & { isTTY?: boolean },
  options: { maxBytes?: number, raw?: boolean, timeoutMs?: number, rejectTty?: boolean } = {},
): Promise<string> {
  if (options.rejectTty !== false && stream.isTTY) {
    throw new ArtiumError('INVALID_INPUT', 'Standard input must be piped, not a terminal.', 'Pipe the secret into stdin or use --secret-file or --prompt-secrets.')
  }
  const maxBytes = options.maxBytes ?? DEFAULT_SECRET_MAX_BYTES
  const timeoutMs = options.timeoutMs ?? DEFAULT_STDIN_TIMEOUT_MS
  const buffer = await new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = []
    let total = 0
    let settled = false
    const cleanup = () => {
      clearTimeout(timer)
      stream.off('data', onData)
      stream.off('end', onEnd)
      stream.off('error', onError)
    }
    const fail = (error: ArtiumError) => {
      if (settled) return
      settled = true
      cleanup()
      reject(error)
    }
    const onData = (chunk: Buffer | string) => {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8')
      total += bytes.length
      if (total > maxBytes) {
        fail(new ArtiumError('INVALID_INPUT', `Secret input exceeds maximum size of ${maxBytes} bytes.`, 'Provide a smaller secret value.'))
        return
      }
      chunks.push(bytes)
    }
    const onEnd = () => {
      if (settled) return
      settled = true
      cleanup()
      resolve(Buffer.concat(chunks, total))
    }
    const onError = () => {
      fail(new ArtiumError('INVALID_INPUT', 'Secret input stream could not be read.', 'Check the secret input pipe or descriptor and retry.'))
    }
    const timer = setTimeout(() => {
      fail(new ArtiumError('INVALID_INPUT', `Secret input did not reach EOF within ${timeoutMs} ms.`, 'Close stdin after writing the secret or use --secret-file.'))
    }, timeoutMs)
    stream.on('data', onData)
    stream.on('end', onEnd)
    stream.on('error', onError)
  })
  return trimTrailingNewline(buffer.toString('utf8'), options.raw)
}

export async function readSecretFromFd(
  fdText: string,
  options: { maxBytes?: number, raw?: boolean, timeoutMs?: number } = {},
): Promise<string> {
  if (!/^\d+$/.test(fdText)) {
    throw new ArtiumError('INVALID_INPUT', 'Secret descriptor must be an integer >= 3.', 'Pass --secret-fd <field>=<fd> with an inherited pipe, socket, or regular file.')
  }
  const fd = Number(fdText)
  if (!Number.isSafeInteger(fd) || fd < 3) {
    throw new ArtiumError('INVALID_INPUT', 'Secret descriptor must be >= 3.', 'Pass --secret-fd <field>=<fd> with an inherited pipe, socket, or regular file.')
  }
  const maxBytes = options.maxBytes ?? DEFAULT_SECRET_MAX_BYTES
  let stat
  try {
    stat = fstatSync(fd)
  } catch {
    throw new ArtiumError('INVALID_INPUT', 'Secret descriptor is not open or readable.', 'Pass an open inherited pipe, socket, or regular file descriptor >= 3.')
  }
  if (!stat.isFIFO() && !stat.isSocket() && !stat.isFile()) {
    throw new ArtiumError('INVALID_INPUT', 'Secret descriptor must be a FIFO, socket, or regular file.', 'Pass an open inherited pipe, socket, or regular file descriptor >= 3.')
  }
  if (stat.isFile()) {
    if (stat.size > maxBytes) {
      throw new ArtiumError('INVALID_INPUT', `Secret input exceeds maximum size of ${maxBytes} bytes.`, 'Provide a smaller secret value.')
    }
    return trimTrailingNewline(readBoundedFromFdSync(fd, maxBytes).toString('utf8'), options.raw)
  }
  const stream = createReadStream('', { fd, autoClose: false })
  return readSecretFromStream(stream, { maxBytes, raw: options.raw, timeoutMs: options.timeoutMs, rejectTty: false })
}

export async function promptSecret(
  label: string,
  options: {
    stdin?: NodeJS.ReadableStream & { isTTY?: boolean, setRawMode?: (mode: boolean) => void, pause?: () => void, resume?: () => void }
    stderr?: NodeJS.WritableStream & { isTTY?: boolean }
  } = {},
): Promise<string> {
  const stdin = options.stdin ?? process.stdin
  const stderr = options.stderr ?? process.stderr
  if (!stdin.isTTY || !stderr.isTTY) {
    throw new ArtiumError('INVALID_INPUT', 'Interactive secret prompting requires terminal stdin and stderr.', 'Use --secret-file, --secret-stdin, or --secret-fd.')
  }
  const { emitKeypressEvents } = process.getBuiltinModule('node:readline')
  emitKeypressEvents(stdin)
  stdin.setRawMode?.(true)
  stdin.resume?.()
  try {
    return await new Promise<string>((resolve, reject) => {
      let secret = ''
      const onKeypress = (text: string, key: { name?: string, ctrl?: boolean } = {}) => {
        if (key.name === 'return' || (key.ctrl && key.name === 'c')) {
          stdin.off('keypress', onKeypress)
          if (key.ctrl) reject(new ArtiumError('CANCELLED'))
          else resolve(secret)
        } else if (key.name === 'backspace') {
          secret = Array.from(secret).slice(0, -1).join('')
        } else if (text && !key.ctrl && !/\p{Cc}/u.test(text)) {
          secret += text
        }
      }
      stdin.on('keypress', onKeypress)
      stderr.write(`${label}: `)
    })
  } finally {
    stdin.setRawMode?.(false)
    stdin.pause?.()
    stderr.write('\n')
  }
}

function collectLeafStrings(value: unknown, out: string[]): void {
  if (typeof value === 'string') {
    if (value.length > 0) out.push(value)
    return
  }
  if (Array.isArray(value)) {
    for (const item of value) collectLeafStrings(item, out)
    return
  }
  if (value !== null && typeof value === 'object') {
    for (const child of Object.values(value)) collectLeafStrings(child, out)
  }
}

function parseTypedSecret(spec: SecretFieldSpec, rawValue: unknown, rawSecrets: string[]): unknown {
  if (spec.type === 'object') {
    if (typeof rawValue === 'string') {
      if (rawValue.length > 0) rawSecrets.push(rawValue)
      let parsed: unknown
      try { parsed = JSON.parse(rawValue) }
      catch { throw new ArtiumError('INVALID_INPUT', `Secret field ${JSON.stringify(spec.name)} must be valid JSON.`, 'Provide a JSON object for this secret field.') }
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new ArtiumError('INVALID_INPUT', `Secret field ${JSON.stringify(spec.name)} must be a JSON object.`, 'Provide a JSON object for this secret field.')
      }
      collectLeafStrings(parsed, rawSecrets)
      return parsed
    }
    if (rawValue !== null && typeof rawValue === 'object' && !Array.isArray(rawValue)) {
      collectLeafStrings(rawValue, rawSecrets)
      return rawValue
    }
    throw new ArtiumError('INVALID_INPUT', `Secret field ${JSON.stringify(spec.name)} must be a JSON object.`, 'Provide a JSON object for this secret field.')
  }
  if (typeof rawValue !== 'string') {
    throw new ArtiumError('INVALID_INPUT', `Secret field ${JSON.stringify(spec.name)} must be a string.`, 'Provide a string secret value.')
  }
  if (rawValue.length > 0) rawSecrets.push(rawValue)
  return rawValue
}

export const pathPlaceholder = '<path>'
/** Refuses the placeholder of a printed next step, which would otherwise be a valid file name. */
export function refusePlaceholder(flag: string, value: string | undefined): void {
  if (value === pathPlaceholder) throw new ArtiumError('INVALID_INPUT', `${flag} still has the placeholder ${pathPlaceholder}. Nothing was sent.`, `Replace ${pathPlaceholder} with a file path.`)
}

function splitFieldAssignment(text: string, flag: string): [string, string] {
  const sep = text.indexOf('=')
  if (sep <= 0 || sep === text.length - 1) {
    throw new ArtiumError('INVALID_INPUT', `Expected ${flag} <field>=<value>.`, `Use ${flag} <field>=<value>.`)
  }
  return [text.slice(0, sep), text.slice(sep + 1)]
}

function refuseAliases(spec: readonly SecretFieldSpec[], supplied: ReadonlySet<string>): void {
  const twice = spec.find(field => field.aliasOf !== undefined && supplied.has(field.name) && supplied.has(field.aliasOf))
  if (twice) throw new ArtiumError('INVALID_INPUT', `Supply only one of ${twice.aliasOf} or ${twice.name}.`, 'Both name the same secret. Supply it once.')
}

/**
 * What the secret flags supply, checked without reading any source: the fields they name, and whether a JSON source or prompts can add fields they leave unnamed.
 * Prompts ask only for required fields.
 */
export function secretSources(spec: readonly SecretFieldSpec[], options: SecretInputOptions): { named: Set<string>, json: boolean, prompts: boolean } {
  const known = new Set(spec.map(item => item.name)), named = new Set<string>()
  const name = (fieldName: string) => {
    if (!known.has(fieldName)) throw new ArtiumError('INVALID_INPUT', `Unknown secret field ${JSON.stringify(fieldName)}.`, `Valid secret fields: ${spec.map(item => item.name).join(', ') || 'none'}.`)
    if (named.has(fieldName)) throw new ArtiumError('INVALID_INPUT', `Duplicate secret input for field ${JSON.stringify(fieldName)}.`, 'Supply each secret field once.')
    named.add(fieldName)
  }
  if (options.secretStdin && options.secretsJsonStdin) {
    throw new ArtiumError('INVALID_INPUT', '--secret-stdin and --secrets-json-stdin cannot be combined.', 'Choose one stdin secret source.')
  }
  for (const entry of options.secretFiles ?? []) {
    const [fieldName, path] = splitFieldAssignment(entry, '--secret-file')
    name(fieldName); refusePlaceholder('--secret-file', path)
  }
  for (const entry of options.secretFds ?? []) name(splitFieldAssignment(entry, '--secret-fd')[0])
  if (options.secretStdin !== undefined) name(options.secretStdin)
  refuseAliases(spec, options.promptSecrets ? new Set([...named, ...spec.filter(item => item.required !== false).map(item => item.name)]) : named)
  return { named, json: options.secretsJsonFile !== undefined || options.secretsJsonStdin === true, prompts: options.promptSecrets === true }
}

export async function readSecrets(spec: readonly SecretFieldSpec[], options: SecretInputOptions): Promise<ReadSecretsResult> {
  secretSources(spec, options)
  const byName = new Map(spec.map(item => [item.name, item]))
  const values: Record<string, unknown> = {}
  const rawSecrets: string[] = []
  const assign = (fieldName: string, rawValue: unknown) => {
    const field = byName.get(fieldName)
    if (!field) {
      throw new ArtiumError('INVALID_INPUT', `Unknown secret field ${JSON.stringify(fieldName)}.`, `Valid secret fields: ${spec.map(item => item.name).join(', ') || 'none'}.`)
    }
    if (Object.hasOwn(values, fieldName)) {
      throw new ArtiumError('INVALID_INPUT', `Duplicate secret input for field ${JSON.stringify(fieldName)}.`, 'Supply each secret field once.')
    }
    values[fieldName] = parseTypedSecret(field, rawValue, rawSecrets)
  }

  if (options.secretsJsonFile !== undefined) {
    const raw = readPrivateSecretFile(options.secretsJsonFile, { maxBytes: PEM_SECRET_MAX_BYTES, raw: true, ownerUid: options.ownerUid })
    let parsed: unknown
    try { parsed = JSON.parse(raw) }
    catch { throw new ArtiumError('INVALID_INPUT', 'Secrets JSON file must contain a JSON object.', 'Fix the JSON syntax in the secrets file.') }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new ArtiumError('INVALID_INPUT', 'Secrets JSON file must contain a JSON object.', 'Provide a JSON object mapping secret field names to values.')
    }
    for (const [key, val] of Object.entries(parsed)) assign(key, val)
  }

  for (const entry of options.secretFiles ?? []) {
    const [fieldName, filePath] = splitFieldAssignment(entry, '--secret-file')
    const field = byName.get(fieldName)
    if (!field) {
      throw new ArtiumError('INVALID_INPUT', `Unknown secret field ${JSON.stringify(fieldName)}.`, `Valid secret fields: ${spec.map(item => item.name).join(', ') || 'none'}.`)
    }
    const maxBytes = field.pem ? PEM_SECRET_MAX_BYTES : DEFAULT_SECRET_MAX_BYTES
    const content = readPrivateSecretFile(filePath, { maxBytes, raw: options.rawSecret, ownerUid: options.ownerUid })
    assign(fieldName, content)
  }

  for (const entry of options.secretFds ?? []) {
    const [fieldName, fdText] = splitFieldAssignment(entry, '--secret-fd')
    const field = byName.get(fieldName)
    if (!field) {
      throw new ArtiumError('INVALID_INPUT', `Unknown secret field ${JSON.stringify(fieldName)}.`, `Valid secret fields: ${spec.map(item => item.name).join(', ') || 'none'}.`)
    }
    const maxBytes = field.pem ? PEM_SECRET_MAX_BYTES : DEFAULT_SECRET_MAX_BYTES
    const content = await readSecretFromFd(fdText, { maxBytes, raw: options.rawSecret, timeoutMs: options.stdinTimeoutMs })
    assign(fieldName, content)
  }

  if (options.secretsJsonStdin) {
    const raw = await readSecretFromStream(options.stdin ?? process.stdin, {
      maxBytes: DEFAULT_SECRET_MAX_BYTES, raw: true, timeoutMs: options.stdinTimeoutMs,
    })
    let parsed: unknown
    try { parsed = JSON.parse(raw) }
    catch { throw new ArtiumError('INVALID_INPUT', 'Secrets JSON stdin must contain a JSON object.', 'Provide a valid JSON object on stdin.') }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new ArtiumError('INVALID_INPUT', 'Secrets JSON stdin must contain a JSON object.', 'Provide a JSON object mapping secret field names to values.')
    }
    for (const [key, val] of Object.entries(parsed)) assign(key, val)
  }

  if (options.secretStdin !== undefined) {
    const field = byName.get(options.secretStdin)
    if (!field) {
      throw new ArtiumError('INVALID_INPUT', `Unknown secret field ${JSON.stringify(options.secretStdin)}.`, `Valid secret fields: ${spec.map(item => item.name).join(', ') || 'none'}.`)
    }
    const content = await readSecretFromStream(options.stdin ?? process.stdin, {
      maxBytes: DEFAULT_SECRET_MAX_BYTES, raw: options.rawSecret, timeoutMs: options.stdinTimeoutMs,
    })
    assign(options.secretStdin, content)
  }

  const prompted = options.promptSecrets ? spec.filter(field => field.required !== false && !Object.hasOwn(values, field.name)) : []
  refuseAliases(spec, new Set([...Object.keys(values), ...prompted.map(field => field.name)]))
  for (const field of prompted) assign(field.name, await promptSecret(field.label ?? field.name, { stdin: options.stdin, stderr: options.stderr }))
  return { values, rawSecrets }
}

export interface AdminOutputGuard {
  addSecrets(secrets: readonly (string | undefined)[]): void
  write(stream: 'stdout' | 'stderr', text: string): void
  containsSecret(text: string): boolean
}

export function createAdminOutputGuard(
  initialSecrets: readonly (string | undefined)[],
  sink: (stream: 'stdout' | 'stderr', text: string) => void,
): AdminOutputGuard {
  const known = new Set<string>()
  let scanner = new SecretScanner([])
  const rebuild = () => {
    scanner = new SecretScanner([...known])
  }
  const addSecrets = (secrets: readonly (string | undefined)[]) => {
    let changed = false
    for (const value of secrets) {
      if (typeof value === 'string' && value.length > 0 && !known.has(value)) {
        known.add(value)
        changed = true
      }
    }
    if (changed) rebuild()
  }
  addSecrets(initialSecrets)
  return {
    addSecrets,
    containsSecret(text: string): boolean {
      const check = new SecretScanner([...known])
      return check.scan('stdout', Buffer.from(text, 'utf8'))
    },
    write(stream: 'stdout' | 'stderr', text: string): void {
      if (scanner.scan(stream, Buffer.from(text, 'utf8'))) {
        throw new ArtiumError('SECRET_IN_OUTPUT')
      }
      sink(stream, text)
    },
  }
}
