import { parseArgs } from 'node:util'
import { toolManifests } from './tool-manifests.js'
import { ArtiumError } from './errors.js'
import type { RunInput } from './api.js'
import { technitiumInput } from './technitium-input.js'
import { scanRestCallCliInput } from './rest-axi.js'

export const beforeOptionTerminator = (args: readonly string[]): readonly string[] => { const end = args.indexOf('--'); return end < 0 ? args : args.slice(0, end) }
export const hasHaHelpOption = (args: readonly string[]): boolean => beforeOptionTerminator(args).some(a => a === '--help' || a === '-h')

export function normalizeGiteaFileArguments(args: readonly string[]): string[] {
  const fileFlags = inputFileFlags('gitea-axi', args)
  if (!fileFlags.length) return [...args]
  const route = toolManifests['gitea-axi'].commands.find(r => r.command && r.command.split(' ').every((w, i) => args[i] === w))!, len = route.command.split(' ').length
  let parsed
  try {
    parsed = parseArgs({
      args: args.slice(len).map(a => { const m = /^--([^=]+)=(true|false)$/.exec(a); return m && route.flags[m[1] as keyof typeof route.flags] === 'boolean' ? '--' + m[1] : a }),
      allowPositionals: true, strict: true, tokens: true,
      options: Object.fromEntries(Object.entries(route.flags).map(([n, t]) => {
        const short = Object.entries(route.shortFlags).find(([, target]) => target === n)?.[0]
        return [n, { type: t === 'boolean' ? 'boolean' : 'string', ...(short ? { short } : {}), multiple: (route.repeatableFlags as readonly string[]).includes(n) }]
      })),
    })
  } catch { throw new ArtiumError('INVALID_INPUT') }
  if (parsed.values.help && !args.includes('--help=false')) return [...args]
  const indexes = new Set(parsed.tokens.flatMap(t => t.kind === 'option' && fileFlags.includes(t.name) && t.rawName.startsWith('-') && !t.rawName.startsWith('--') ? [t.index] : []))
  return args.flatMap((a, i) => indexes.has(i - len) ? parsed.tokens.flatMap(t => t.kind === 'option' && t.index === i - len ? ['--' + t.name + (t.inlineValue ? '=' + t.value : '')] : []) : [a])
}

export function inputFileFlags(tool: string, args: readonly string[]): string[] {
  const manifest = toolManifests[tool as keyof typeof toolManifests]
  if (!manifest || !('adapterBoundary' in manifest)) return []
  const flags = 'inputFileFlags' in manifest.adapterBoundary ? manifest.adapterBoundary.inputFileFlags : tool === 'mg-axi' ? ['file'] : []
  if (!flags.length) return []
  let leading = 0
  if (tool === 'az-axi') while (args[leading]?.startsWith('-')) { const t = args[leading++]; if (!t.includes('=') && t !== '--full') leading++; else if (t === '--full' && ['true', 'false'].includes(args[leading])) leading++ }
  const route = [...manifest.commands].sort((a, b) => b.command.length - a.command.length).find(r => r.command.split(' ').every((w, i) => args[leading + i] === w))
  return route ? flags.filter(n => Object.hasOwn(route.flags, n)) : []
}

export function falconGraphqlQueryIndex(args: readonly string[]): number | undefined {
  if (args[0] !== 'identity' || args[1] !== 'graphql' || args.includes('--help')) return undefined
  for (let i = args.length - 1; i >= 2; i--) {
    if (args[i] === '--query') return args[i + 1]?.startsWith('@') ? i + 1 : undefined
    if (args[i].startsWith('--query=')) return undefined
  }
  return undefined
}

export function ghReleaseUploadFileIndexes(args: readonly string[]): number[] {
  if (args[0] !== 'release' || args[1] !== 'upload' || args.some(a => a === '--help' || a === '-h')) return []
  const pos: number[] = []
  for (let i = 2; i < args.length; i++) { if (!args[i].startsWith('-')) pos.push(i); else if (['-R', '--repo', '--confirm'].includes(args[i])) i++ }
  return pos.slice(1)
}

export function validateFileInput(tool: string, args: readonly string[], input: RunInput): void {
  if (!input.files?.length) return
  if (tool === 'rest-axi') { const s = scanRestCallCliInput(args); if (!s.fileOption || input.files.length !== 1 || input.files[0]!.name !== s.fileOption.path) throw new ArtiumError('UNSUPPORTED_INPUT'); return }
  if (tool === 'gitea-axi') args = normalizeGiteaFileArguments(args)
  const flags = inputFileFlags(tool, args), names = new Set<string>()
  if (tool === 'gh-axi') for (const i of ghReleaseUploadFileIndexes(args)) names.add(args[i])
  const gql = tool === 'falcon-axi' ? falconGraphqlQueryIndex(args) : undefined; if (gql !== undefined) names.add(args[gql].slice(1))
  const help = tool === 'ha-axi' ? hasHaHelpOption(args) : args.some(a => ['--help', '-h', '--version', '-v', '-V'].includes(a))
  if (!help) for (let i = 0; i < args.length && args[i] !== '--'; i++) {
    const tok = args[i], eq = tok.indexOf('=')
    if (tok.startsWith('--') && flags.includes(tok.slice(2, eq < 0 ? undefined : eq))) names.add(eq < 0 ? args[++i] : tok.slice(eq + 1))
  }
  if (tool === 'technitium-axi' && names.size === 1) {
    const route = toolManifests['technitium-axi'].commands.find(r => r.command.split(' ').every((w, i) => args[i] === w))
    if (!route?.operation) throw new ArtiumError('INVALID_INPUT')
    technitiumInput(route.operation, [...names][0], input); return
  }
  if (input.files.some(f => !names.has(f.name))) throw new ArtiumError('UNSUPPORTED_INPUT')
}
