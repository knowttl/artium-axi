import { parseArgs } from 'node:util'
import { toolManifests } from './tool-manifests.js'
import { ArtiumError } from './errors.js'
import type { RunInput } from './api.js'
import { technitiumInput } from './technitium-input.js'
import { scanRestCallCliInput } from './rest-axi.js'

export function beforeOptionTerminator(args: readonly string[]): readonly string[] {
  const end = args.indexOf('--')
  return end < 0 ? args : args.slice(0, end)
}

export function hasHaHelpOption(args: readonly string[]): boolean {
  return beforeOptionTerminator(args).some(arg => arg === '--help' || arg === '-h')
}

export function normalizeGiteaFileArguments(args: readonly string[]): string[] {
  const fileFlags = inputFileFlags('gitea-axi', args)
  if (!fileFlags.length) return [...args]
  const route = toolManifests['gitea-axi'].commands.find(route => route.command && route.command.split(' ').every((word, index) => args[index] === word))!
  const length = route.command.split(' ').length
  let parsed
  try {
    parsed = parseArgs({ args: args.slice(length).map(arg => {
      const match = /^--([^=]+)=(true|false)$/.exec(arg)
      return match && route.flags[match[1] as keyof typeof route.flags] === 'boolean' ? '--' + match[1] : arg
    }), allowPositionals: true, strict: true, tokens: true,
    options: Object.fromEntries(Object.entries(route.flags).map(([name, type]) => {
      const short = Object.entries(route.shortFlags).find(([, target]) => target === name)?.[0]
      return [name, { type: type === 'boolean' ? 'boolean' : 'string', ...(short ? { short } : {}),
        multiple: (route.repeatableFlags as readonly string[]).includes(name) }]
    })) })
  } catch { throw new ArtiumError('INVALID_INPUT') }
  if (parsed.values.help && !args.includes('--help=false')) return [...args]
  const indexes = new Set(parsed.tokens.flatMap(token => token.kind === 'option' && fileFlags.includes(token.name)
    && token.rawName.startsWith('-') && !token.rawName.startsWith('--') ? [token.index] : []))
  return args.flatMap((arg, index) => indexes.has(index - length)
    ? parsed.tokens.flatMap(token => token.kind === 'option' && token.index === index - length
      ? ['--' + token.name + (token.inlineValue ? '=' + token.value : '')] : []) : [arg])
}

// Reviewed inventories declare both the tool's file flags and each command's flags.
export function inputFileFlags(tool: string, args: readonly string[]): string[] {
  const manifest = toolManifests[tool as keyof typeof toolManifests]
  if (!manifest || !('adapterBoundary' in manifest)) return []
  const flags = 'inputFileFlags' in manifest.adapterBoundary ? manifest.adapterBoundary.inputFileFlags
    : tool === 'mg-axi' ? ['file'] : []
  if (!flags.length) return []
  let leading = 0
  if (tool === 'az-axi') {
    while (args[leading]?.startsWith('-')) {
      const token = args[leading++]
      if (!token.includes('=') && token !== '--full') leading++
      else if (token === '--full' && ['true', 'false'].includes(args[leading])) leading++
    }
  }
  const route = [...manifest.commands].sort((a, b) => b.command.length - a.command.length)
    .find(route => route.command.split(' ').every((word, index) => args[leading + index] === word))
  if (!route) return []
  return flags.filter(name => Object.hasOwn(route.flags, name))
}

export function falconGraphqlQueryIndex(args: readonly string[]): number | undefined {
  if (args[0] !== 'identity' || args[1] !== 'graphql' || args.includes('--help')) return undefined
  for (let index = args.length - 1; index >= 2; index--) {
    if (args[index] === '--query') return args[index + 1]?.startsWith('@') ? index + 1 : undefined
    if (args[index].startsWith('--query=')) return undefined
  }
  return undefined
}

export function ghReleaseUploadFileIndexes(args: readonly string[]): number[] {
  if (args[0] !== 'release' || args[1] !== 'upload' || args.some(arg => ['--help', '-h'].includes(arg))) return []
  const positionals: number[] = []
  for (let index = 2; index < args.length; index++) {
    if (!args[index].startsWith('-')) positionals.push(index)
    else if (['-R', '--repo', '--confirm'].includes(args[index])) index++
  }
  return positionals.slice(1)
}

export function validateFileInput(tool: string, args: readonly string[], input: RunInput): void {
  if (!input.files?.length) return
  if (tool === 'rest-axi') {
    const scanned = scanRestCallCliInput(args)
    if (!scanned.fileOption || input.files.length !== 1 || input.files[0]!.name !== scanned.fileOption.path) {
      throw new ArtiumError('UNSUPPORTED_INPUT')
    }
    return
  }
  if (tool === 'gitea-axi') args = normalizeGiteaFileArguments(args)
  const flags = inputFileFlags(tool, args)
  const names = new Set<string>()
  if (tool === 'gh-axi') for (const index of ghReleaseUploadFileIndexes(args)) names.add(args[index])
  const graphqlQuery = tool === 'falcon-axi' ? falconGraphqlQueryIndex(args) : undefined
  if (graphqlQuery !== undefined) names.add(args[graphqlQuery].slice(1))
  const help = tool === 'ha-axi' ? hasHaHelpOption(args) : args.some(arg => ['--help', '-h', '--version', '-v', '-V'].includes(arg))
  if (!help) {
    for (let index = 0; index < args.length; index++) {
      const token = args[index]
      if (token === '--') break
      const equals = token.indexOf('=')
      if (!flags.includes(token.slice(2).split('=')[0]) || !token.startsWith('--')) continue
      names.add(equals < 0 ? args[++index] : token.slice(equals + 1))
    }
  }
  if (tool === 'technitium-axi' && names.size === 1) {
    const manifest = toolManifests['technitium-axi']
    const route = manifest.commands.find(route => route.command.split(' ').every((word, index) => args[index] === word))
    if (!route?.operation) throw new ArtiumError('INVALID_INPUT')
    technitiumInput(route.operation, [...names][0], input)
    return
  }
  if (input.files?.some(file => !names.has(file.name))) throw new ArtiumError('UNSUPPORTED_INPUT')
}
