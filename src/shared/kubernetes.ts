import { z } from 'zod'
import { ArtiumError } from './errors.js'
import { instanceNameSchema } from './instance.js'

export const kubernetesHostedCommands = [
  'workspace create <directory>', 'workspace show <id>', 'workspace download <id> <path> --output <absolute-file>', 'workspace delete <id>',
  'session list', 'session start <kind> [--workspace <id>] [--stdin-file <file>] -- <native arguments>',
  'session show <id> [--wait]', 'session output <id> [--after <sequence>] [--wait]', 'session confirm <id> --digest <exact-digest>', 'session cancel <id> --confirm',
  'session artifact <id> <path> --output <absolute-file>', 'tunnel <session-id> --port <remote-port> [--port <remote-port>]', 'credential <result-id> --credential-fd <private-pipe-fd>',
] as const
const readCmds = ['workspace show', 'workspace download', 'session list', 'session show', 'session output', 'session artifact']
const kinds = ['watch', 'logs', 'exec', 'attach', 'apply', 'create', 'cp', 'port-forward'] as const
export const kubernetesHostedRoutes = kubernetesHostedCommands.map(u => { const command = u.split(' ').slice(0, /^(tunnel|credential) /.test(u) ? 1 : 2).join(' '); return { command, effect: readCmds.includes(command) ? 'read' : 'write' } })
  .filter(r => r.command !== 'session start').concat(kinds.map(k => ({ command: `session start ${k}`, effect: 'write' })))

export function resolveKubernetesHostedCommand(args: readonly string[]): string | undefined {
  let i = 0; while (args[i] === '--json') i++
  const [group, action, ...rest] = args.slice(i)
  if (group === 'tunnel' || group === 'credential') return group
  if (group !== 'workspace' && group !== 'session') return undefined
  if (group === 'session' && action === 'start') { const k = rest[0]; return k === '--help' || k === undefined ? 'session start' : kubernetesHostedRoutes.find(r => r.command === `session start ${k}`)?.command }
  const { route, help } = kubernetesHostedArguments(rest, group, action)
  return help && (action === undefined || action === '--help') ? group : kubernetesHostedRoutes.find(r => r.command === route)?.command
}

const k8sBools = ['--json', '--help', '--wait', '--ready', '--confirm'], k8sVals = ['--workspace', '--stdin-file', '--input-workspace', '--input-path', '--timeout', '--output-limit', '--digest', '--after', '--output']
const k8sAllowed: Record<string, string[]> = { 'workspace create': [], 'workspace show': [], 'workspace delete': [], 'workspace download': ['--output'], 'session list': [], 'session start': k8sVals.filter(f => !['--digest', '--after', '--output'].includes(f)), 'session show': ['--wait', '--ready'], 'session output': ['--after', '--wait'], 'session confirm': ['--digest'], 'session cancel': ['--confirm'], 'session artifact': ['--output'] }
export function kubernetesHostedArguments(rest: readonly string[], group: string, action?: string) {
  const sep = rest.indexOf('--'), controls = sep === -1 ? rest : rest.slice(0, sep), native = sep === -1 ? [] : rest.slice(sep + 1), flags = new Map<string, string>(), positionals: string[] = []
  for (let i = 0; i < controls.length; i++) {
    const w = controls[i]
    if (k8sBools.includes(w)) { if (flags.has(w)) throw new ArtiumError('INVALID_INPUT'); flags.set(w, 'true') }
    else if (k8sVals.includes(w)) { if (flags.has(w) || !controls[i + 1] || controls[i + 1].startsWith('--')) throw new ArtiumError('INVALID_INPUT'); flags.set(w, controls[++i]) }
    else if (w.startsWith('-')) throw new ArtiumError('INVALID_INPUT')
    else positionals.push(w)
  }
  const help = action === '--help' || flags.has('--help') || action === undefined, route = `${group} ${action}`
  if (!help && (!k8sAllowed[route] || [...flags.keys()].some(f => f !== '--json' && !k8sAllowed[route].includes(f)) || (route !== 'session start' && sep !== -1) || (flags.has('--wait') && flags.has('--ready')))) throw new ArtiumError('INVALID_INPUT')
  return { flags, positionals, native, help, route }
}

const intRange = (min: number, max: number) => z.number().int().min(min).max(max)
export const kubernetesSessionKind = z.enum(kinds)
export const kubernetesSessionPolicy = z.strictObject({ grants: z.record(z.string().min(1).max(128), z.array(kubernetesSessionKind).max(8)), lifetimeSeconds: intRange(1, 1800).optional(), outputBytes: intRange(1, 1048576).optional() })
export const kubernetesWorkspacePath = z.string().min(1).max(1024).refine(p => !/[\\:\x00-\x1f\x7f]/.test(p) && p.split('/').every(s => s.length > 0 && s !== '.' && s !== '..' && !/[. ]$/.test(s) && !/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(s)))
export const kubernetesFile = z.strictObject({ path: kubernetesWorkspacePath, bytes: intRange(0, 100 * 1024 * 1024), sha256: z.string().regex(/^[a-f0-9]{64}$/) })
export const kubernetesSessionView = z.object({ id: z.uuid(), expiresAt: z.number(), state: z.enum(['starting', 'prepared', 'running', 'exited', 'failed', 'cancelled', 'expired']), artifacts: z.array(kubernetesFile).optional(), remotePorts: z.array(intRange(1, 65535)).optional(), tunnelReady: z.boolean().optional() }).passthrough()
export const kubernetesWorkspaceManifest = z.strictObject({ files: z.array(kubernetesFile).min(1).max(100), lifetimeSeconds: intRange(1, 1800).default(300), instance: instanceNameSchema.optional() })
export const kubernetesSessionStart = z.strictObject({
  kind: kubernetesSessionKind, argv: z.array(z.string().max(8192)).min(1).max(256), workspace: z.uuid().optional(), instance: instanceNameSchema.optional(),
  stdinBase64: z.string().max(4 * Math.ceil(512 * 1024 / 3)).regex(/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/).optional(),
  inputArtifact: z.strictObject({ workspace: z.uuid(), path: kubernetesWorkspacePath }).optional(),
  limits: z.strictObject({ lifetimeSeconds: intRange(1, 1800).optional(), outputBytes: intRange(1, 1048576).optional() }).default({}),
}).refine(i => i.stdinBase64 === undefined || i.inputArtifact === undefined)
