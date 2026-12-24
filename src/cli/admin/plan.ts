import { closeSync, constants, openSync, writeFileSync } from 'node:fs'
import { encode } from '@toon-format/toon'
import { ArtiumError } from '../../shared/errors.js'
import { type AdminOutputGuard, rejectArgvSecrets } from '../secrets.js'

export type FlagKind = 'boolean' | 'string' | 'repeatable'

export interface CommandFlagSpec {
  flags: Readonly<Record<string, FlagKind>>
  minPositionals?: number
  maxPositionals?: number
  usage: string
}

export interface ParsedCommandArgs {
  positionals: string[]
  booleans: Set<string>
  strings: Map<string, string>
  repeatables: Map<string, string[]>
  help: boolean
  json: boolean
}

function readFlagValue(
  args: readonly string[],
  index: number,
  token: string,
  eq: number,
  flag: string,
  validList: string,
  usage: string,
): { value: string, nextIndex: number } {
  if (eq >= 0) {
    const value = token.slice(eq + 1)
    if (value === '') {
      throw new ArtiumError('INVALID_INPUT', `Missing value for flag ${JSON.stringify(flag)}.`, `Valid flags: ${validList}. Usage: ${usage}`)
    }
    return { value, nextIndex: index }
  }
  const value = args[index + 1]
  if (value === undefined || value === '' || value.startsWith('-')) {
    throw new ArtiumError('INVALID_INPUT', `Missing value for flag ${JSON.stringify(flag)}.`, `Valid flags: ${validList}. Usage: ${usage}`)
  }
  return { value, nextIndex: index + 1 }
}

export function parseCommandArgs(args: readonly string[], spec: CommandFlagSpec): ParsedCommandArgs {
  rejectArgvSecrets(args)
  const allFlags: Record<string, FlagKind> = { '--help': 'boolean', '--json': 'boolean', ...spec.flags }
  const validList = Object.keys(allFlags).join(', ')
  const positionals: string[] = []
  const booleans = new Set<string>()
  const strings = new Map<string, string>()
  const repeatables = new Map<string, string[]>()

  for (let index = 0; index < args.length; index++) {
    const token = args[index]
    if (!token.startsWith('-')) {
      positionals.push(token)
      continue
    }
    const eq = token.indexOf('=')
    const flag = eq >= 0 ? token.slice(0, eq) : token
    const kind = Object.hasOwn(allFlags, flag) ? allFlags[flag] : undefined
    if (!kind) {
      throw new ArtiumError(
        'INVALID_INPUT',
        `Unknown flag ${JSON.stringify(flag)}.`,
        `Valid flags: ${validList}. Usage: ${spec.usage}`,
      )
    }
    if (kind === 'boolean') {
      if (eq >= 0) {
        throw new ArtiumError('INVALID_INPUT', `Unexpected value for flag ${JSON.stringify(flag)}.`, `Valid flags: ${validList}.`)
      }
      if (booleans.has(flag)) {
        throw new ArtiumError('INVALID_INPUT', `Duplicate flag ${JSON.stringify(flag)}.`, `Valid flags: ${validList}.`)
      }
      booleans.add(flag)
    } else if (kind === 'string') {
      if (strings.has(flag)) {
        throw new ArtiumError('INVALID_INPUT', `Duplicate flag ${JSON.stringify(flag)}.`, `Valid flags: ${validList}.`)
      }
      const parsed = readFlagValue(args, index, token, eq, flag, validList, spec.usage)
      index = parsed.nextIndex
      strings.set(flag, parsed.value)
    } else {
      const parsed = readFlagValue(args, index, token, eq, flag, validList, spec.usage)
      index = parsed.nextIndex
      const list = repeatables.get(flag) ?? []
      list.push(parsed.value)
      repeatables.set(flag, list)
    }
  }

  const help = booleans.has('--help')
  const json = booleans.has('--json')
  if (!help) {
    const min = spec.minPositionals ?? 0
    const max = spec.maxPositionals ?? 0
    if (positionals.length < min || positionals.length > max) {
      throw new ArtiumError('INVALID_INPUT', `Invalid arguments. Expected ${min === max ? min : `${min}-${max}`} positional argument(s).`, `Usage: ${spec.usage}`)
    }
  }
  return { positionals, booleans, strings, repeatables, help, json }
}

export function handleGroupHelp(
  args: readonly string[],
  options: { helpText: string, usage: string, allowEmpty?: boolean },
  guard: AdminOutputGuard,
): boolean {
  const first = args[0]
  if (!first) {
    if (options.allowEmpty === false) return false
    guard.write('stdout', options.helpText)
    return true
  }
  if (first !== '--help' && first !== '-h') return false
  const parsed = parseCommandArgs(['--help', ...args.slice(1)], { flags: {}, usage: options.usage })
  if (parsed.positionals.length > 0) {
    throw new ArtiumError(
      'INVALID_INPUT',
      `Unexpected argument ${JSON.stringify(parsed.positionals[0])}.`,
      `Valid flags: --help, --json. Usage: ${options.usage}`,
    )
  }
  guard.write('stdout', options.helpText)
  return true
}

export interface PlannedChange {
  field: string
  before: unknown
  after: unknown
}

export function emitStructured(guard: AdminOutputGuard, payload: unknown, json: boolean): void {
  guard.write('stdout', (json ? JSON.stringify(payload) : encode(payload)) + '\n')
}

export type SecretMarker = '[provided]' | '[unchanged]' | '[required]' | '[if in JSON]'

export function computeChanges(
  before: Record<string, unknown>,
  after: Record<string, unknown>,
  secretMarkers: Readonly<Record<string, SecretMarker>> = {},
): PlannedChange[] {
  const keys = new Set([...Object.keys(before), ...Object.keys(after), ...Object.keys(secretMarkers)])
  const changes: PlannedChange[] = []
  for (const key of keys) {
    if (Object.hasOwn(secretMarkers, key)) {
      changes.push({ field: key, before: '[redacted]', after: secretMarkers[key] })
      continue
    }
    const prev = before[key]
    const next = after[key]
    if (JSON.stringify(prev) !== JSON.stringify(next)) {
      changes.push({ field: key, before: prev ?? null, after: next ?? null })
    }
  }
  return changes
}

export function emitDryRun(
  guard: AdminOutputGuard,
  options: {
    action: string
    target: string
    changes: readonly PlannedChange[]
    next: string
    json: boolean
  },
): void {
  emitStructured(guard, {
    status: 'dry-run',
    action: options.action,
    target: options.target,
    changes: options.changes,
    next: options.next,
  }, options.json)
}

export function emitNoOp(
  guard: AdminOutputGuard,
  options: {
    action: string
    target: string
    message?: string
    json: boolean
  },
): void {
  emitStructured(guard, {
    status: 'no-op',
    action: options.action,
    target: options.target,
    ...(options.message ? { message: options.message } : {}),
  }, options.json)
}

export function computeListDelta(
  current: readonly string[],
  options: { add?: readonly string[], remove?: readonly string[], set?: readonly string[] },
): { next: string[], changed: boolean } {
  const hasAdd = (options.add?.length ?? 0) > 0
  const hasRemove = (options.remove?.length ?? 0) > 0
  const hasSet = options.set !== undefined
  if (hasSet && (hasAdd || hasRemove)) {
    throw new ArtiumError('INVALID_INPUT', '--set cannot be combined with --add or --remove.', 'Use either --set or --add/--remove.')
  }
  if (!hasSet && !hasAdd && !hasRemove) {
    throw new ArtiumError('INVALID_INPUT', 'Specify at least one of --add, --remove, or --set.', 'Use --add <item>, --remove <item>, or --set <item>.')
  }
  const currentSet = new Set(current)
  const nextSet = hasSet ? new Set(options.set) : new Set(current)
  if (!hasSet) {
    for (const item of options.add ?? []) nextSet.add(item)
    for (const item of options.remove ?? []) nextSet.delete(item)
  }
  const changed = currentSet.size !== nextSet.size || [...nextSet].some(item => !currentSet.has(item))
  return { next: [...nextSet].sort(), changed }
}

export function openPrivateNewFile(path: string, label = 'Output file'): number {
  if (!path) {
    throw new ArtiumError('INVALID_INPUT', `${label} path is required.`, 'Provide a path to a new file.')
  }
  const flags = constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | (constants.O_NOFOLLOW ?? 0)
  try {
    return openSync(path, flags, 0o600)
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    if (code === 'EEXIST') {
      throw new ArtiumError('INVALID_INPUT', `${label} ${JSON.stringify(path)} already exists.`, 'Choose a new file path that does not exist yet.')
    }
    if (code === 'ELOOP') {
      throw new ArtiumError('INVALID_INPUT', `${label} ${JSON.stringify(path)} must not be a symbolic link.`, 'Choose a new regular file path.')
    }
    throw new ArtiumError('INVALID_INPUT', `Could not create ${label.toLowerCase()} ${JSON.stringify(path)}.`, 'Verify the parent directory exists and is writable.')
  }
}

export function writePrivateNewFile(path: string, content: string, label = 'Output file'): void {
  const fd = openPrivateNewFile(path, label)
  try {
    writeFileSync(fd, content, 'utf8')
  } finally {
    closeSync(fd)
  }
}
