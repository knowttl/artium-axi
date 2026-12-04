import { isAbsolute } from 'node:path'
import inventory from '../../../tools/inventories/ha-axi.json' with { type: 'json' }
import { decode, encode } from '@toon-format/toon'
import { classifyCommand } from './classify.js'
import { ArtiumError } from '../../shared/errors.js'
import { beforeOptionTerminator, hasHaHelpOption } from '../../shared/file-input.js'
import { runnerLimits, toolPaths } from '../config.js'
import type { SecretSource } from '../store/secret-source.js'
import type { RunnerInput } from '../runner/input.js'
import type { Adapter } from './types.js'
import { CredentialProfile } from './credential-profile.js'
import { invalidCommand, unknownFlag } from './input-diagnostics.js'
import { writePolicy } from './write-policy.js'

export const haProfile = new CredentialProfile(inventory.credentialSchema, 'ha-axi')
export const haWritePolicy = writePolicy({ supportedOperations: inventory.writeOperations,
  unlocks: 'Selected dedicated Home Assistant write commands with native preview, --execute, exact --confirm and intent journal. Raw api and ws writes are open passthroughs set by the Raw API mode.',
  blocked: 'Unselected write grants, local profile changes, config path, native journal inspection and configuration overrides remain unavailable.' })
const openPassthroughs = ['api', 'ws']
const routes = [...inventory.commands].sort((left, right) => right.command.length - left.command.length)

function authorizeOperation(command: string, settings: Record<string, unknown>) {
  const route = inventory.commands.find(entry => entry.command === command)
  const grant = route && 'grantId' in route ? route.grantId : undefined
  if (!grant) throw new ArtiumError('FLAG_BLOCKED')
  haWritePolicy.authorize(settings, allowed => allowed === grant)
}

function unsafe(token: string) {
  const name = /^--([^=]+)/.exec(token)?.[1]
  return name !== undefined && inventory.adapterBoundary.unsafeOverrides.includes(name)
}

function haArguments(args: readonly string[], input: RunnerInput = {}) {
  const options = beforeOptionTerminator(args)
  if (options.some(unsafe)) throw new ArtiumError('FLAG_BLOCKED')
  const informational = !args.length || args.length === 1 && ['help', '--help', '-h', '--version'].includes(args[0])
  if (informational && (input.files?.length || input.stdin !== undefined)) throw new ArtiumError('UNSUPPORTED_INPUT')
  if (informational) return { args: [...args], fileArguments: [], effect: 'read' as const, grantId: undefined,
    invocation: { command: args[0] === '--version' ? 'version' : args[0] === 'help' ? 'help' : 'home', help: args[0] !== '--version' } }
  const route = routes.find(entry => entry.command.split(' ').every((word, index) => args[index] === word))
  if (!route) {
    const flag = args.findIndex(arg => arg.startsWith('-'))
    const words = (flag < 0 ? args : args.slice(0, flag)).join(' ')
    if (inventory.blockedCommands.some(command => words === command || words.startsWith(command + ' '))) {
      throw new ArtiumError('FLAG_BLOCKED', `Command ${words} is unavailable through artium.`, 'Administrators manage the Home Assistant origin and token in the instance settings.')
    }
    throw invalidCommand('ha-axi', args, inventory.discovery.commands)
  }
  const length = route.command.split(' ').length
  const flags: Record<string, string | undefined> = route.flags
  const rest = args.slice(length)
  if (hasHaHelpOption(rest)) {
    if (input.files?.length || input.stdin !== undefined) throw new ArtiumError('UNSUPPORTED_INPUT')
    return { args: ['--help'], fileArguments: [], effect: 'read' as const, grantId: undefined, invocation: { command: route.command, help: true } }
  }
  const normalized = args.slice(0, length)
  const positionals: string[] = []
  const fileArguments: number[] = []
  const seen = new Set<string>()
  for (let index = 0; index < rest.length; index++) {
    const token = rest[index]
    if (token === '--') { normalized.push(...rest.slice(index)); positionals.push(...rest.slice(index + 1)); break }
    if (!token.startsWith('-') || token === '-') { normalized.push(token); positionals.push(token); continue }
    const match = /^--([a-z][a-z_-]*)(?:=(.*))?$/s.exec(token)
    if (!match || !Object.hasOwn(flags, match[1])) throw unknownFlag('ha-axi', route.command, token, Object.keys(flags))
    const [, name, inline] = match
    seen.add(name)
    if (flags[name] === 'boolean') {
      if (inline !== undefined) throw new ArtiumError('INVALID_INPUT')
      normalized.push(token)
      continue
    }
    const value = inline ?? rest[++index]
    if (value === undefined || inline === undefined && value.startsWith('-') && value !== '-') throw new ArtiumError('INVALID_INPUT')
    if (inventory.adapterBoundary.inputFileFlags.includes(name)) {
      if (!input.files?.some(file => file.name === value)) throw new ArtiumError('UNSUPPORTED_INPUT')
      normalized.push(`--${name}`, value)
      fileArguments.push(normalized.length - 1)
    } else if (inline === undefined) normalized.push(token, value)
    else normalized.push(token)
  }
  if (input.stdin !== undefined || input.files?.some(file => !fileArguments.some(index => normalized[index] === file.name))) {
    throw new ArtiumError('UNSUPPORTED_INPUT')
  }
  let read = route.effect === 'read'
  if (route.command === 'api') {
    const [verb = '', target = ''] = positionals
    const path = (target.startsWith('/') ? target : `/api/${target}`).replace(/\/{2,}/g, '/')
    read = verb.toUpperCase() === 'GET' && !seen.has('body-file') || verb.toUpperCase() === 'POST' && inventory.readPosts.includes(path)
  } else if (route.command === 'ws') read = inventory.webSocketReads.includes(positionals[0] ?? '')
  else if (route.effect === 'write') read = !seen.has('execute')
  const grantId = 'grantId' in route ? route.grantId : undefined
  return { args: normalized, fileArguments, effect: read ? 'read' as const : 'write' as const, grantId,
    invocation: { command: route.command, help: false } }
}

export function haHostedHelp(stdout: string, commands: readonly string[] = inventory.discovery.commands): string {
  const document = decode(stdout) as { description: string, commands: { name: string, effect: string, summary: string }[] }
  return encode({ ...document, tool: 'artium-axi ha-axi',
    commands: document.commands.filter(({ name }) => inventory.discovery.commands.includes(name) && commands.includes(name)),
    help: [inventory.discovery.help] }) + '\n'
}

export function createHaAdapter(source: SecretSource, writeLog?: string): Adapter<unknown> {
  return { name: 'ha-axi', executable: toolPaths['ha-axi'], credentialProfile: haProfile,
    credentialSchema: haProfile.credentialSchema, timeoutMs: runnerLimits.timeoutMs,
    blockedFlags: inventory.adapterBoundary.unsafeOverrides.map(name => `--${name}`), allowedFlagValues: {},
    sensitiveArguments: args => ({ flags: args.filter(arg => arg.startsWith('--')).map(arg => arg.split('=')[0]),
      positions: args.map((_, index) => index) }),
    validateArgs: (args, input) => haArguments(args, input).invocation,
    executesWrite: (args, input) => haArguments(args, input).effect === 'write',
    authorizeOperation,
    rawApi: { commands: openPassthroughs, writes: true, help: (args, input) => haArguments(args, input).invocation.help },
    openPassthroughs,
    requiresRoleWriteGrant: true,
    classify(args, input) {
      const classification = classifyCommand(inventory.commands, (a, i) => haArguments(a, i).invocation, args, input)
      if (classification.command === 'unknown') return classification
      try { return { ...classification, effect: haArguments(args, input).effect } }
      catch { return { command: 'unknown', effect: 'write' } }
    },
    async prepare(args, reference, input) {
      const call = haArguments(args, input)
      if (reference.tool !== 'ha-axi') throw new ArtiumError('CREDENTIAL_INVALID')
      const dedicatedWrite = call.effect === 'write' && !openPassthroughs.includes(call.invocation.command)
      if (dedicatedWrite) {
        authorizeOperation(call.invocation.command, source.getSettings?.(reference) ?? {})
        if (!writeLog || !isAbsolute(writeLog)) throw new ArtiumError('TEMP_UNAVAILABLE')
      }
      const profile = haProfile.prepare('ha-axi', await source.getCredential(reference), dedicatedWrite ? writeLog : undefined, call.effect !== 'write')
      return { executable: process.execPath, args: [toolPaths['ha-axi'], ...call.args],
        fileArguments: call.fileArguments.map(index => index + 1), invocation: call.invocation, effect: call.effect,
        ...(dedicatedWrite && call.grantId ? { write: { operation: call.grantId, target: call.invocation.command, checkArgs: [] } } : {}),
        ...profile, limits: { timeoutMs: runnerLimits.timeoutMs } }
    } }
}
