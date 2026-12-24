import { createRequire } from 'node:module'
import { realpathSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'
import inventory from '../../../tools/inventories/ssh-axi.json' with { type: 'json' }
import { classifyCommand } from './classify.js'
import { ArtiumError } from '../../shared/errors.js'
import { resolveSshManagedCommand } from '../../shared/ssh-execution.js'
import { toolPaths } from '../config.js'
import { CredentialProfile } from './credential-profile.js'
import { verifySourceHashes } from './factory.js'
import { writePolicy } from './write-policy.js'
import type { SshHosts } from '../store/ssh-hosts.js'
import { sshHostUnavailableError } from '../policy/policy.js'
import type { Adapter } from './types.js'
import type { RunnerInput } from '../runner/input.js'

export const sshProfile = new CredentialProfile(inventory.credentialSchema, 'ssh-axi')
const verifiedSsh = new Map<string, string>(), cachedRequire = createRequire(import.meta.url), cachedParsers = new Map<string, (args: string[]) => unknown>(), allSshRoutes = [...inventory.commands, ...inventory.managedCommands]
export const verifySshArtifact = (exe: string): void => { const real = realpathSync(exe), base = pathToFileURL(real); verifySourceHashes(verifiedSsh, real, p => new URL('../' + p, base), inventory.sources) }
export const sshWritePolicy = writePolicy({ unlocks: 'Delegated connection close. Execution and cancellation are open passthroughs that need no grant here; the host lock and access to the host still apply. Sudo additionally requires its distinct approved account and credential.', blocked: 'Credentials and host trust cannot be overridden in arguments. No automatic reconnection or replay; interactive SSH channels and forwarding are unavailable.' })

function managedInvocation(args: readonly string[], exe: string) {
  const cmd = resolveSshManagedCommand(args); if (!cmd || !inventory.managedCommands.some(r => r.command === cmd)) return
  let parse = cachedParsers.get(exe); if (!parse) cachedParsers.set(exe, parse = (cachedRequire(fileURLToPath(new URL('./arguments.js', pathToFileURL(exe)))) as { parseArguments(a: string[]): unknown }).parseArguments)
  parse([...args]); return { command: cmd }
}
function invocation(args: readonly string[], exe: string, input?: RunnerInput) {
  if (input?.stdin !== undefined || input?.files?.length) throw new ArtiumError('UNSUPPORTED_INPUT')
  if (args.some(a => a.startsWith('-') && !['--help', '--json', '--version', '-v', '-V'].includes(a))) throw new ArtiumError('FLAG_BLOCKED')
  const managed = args.includes('--help') ? managedInvocation(args, exe) : undefined; if (managed) return { ...managed, host: undefined, help: true, offline: true }
  const words = args.filter(a => !a.startsWith('-')), cmd = words[0] === 'doctor' ? 'doctor' : words.slice(0, 2).join(' ') || 'home', route = inventory.commands.find(r => r.command === cmd)
  if (!route) throw new ArtiumError('FLAG_BLOCKED')
  const ver = args.some(a => ['--version', '-v', '-V'].includes(a)), exp = cmd === 'home' ? 0 : cmd === 'doctor' ? 1 : 2
  if (ver && args.length !== 1 || args.filter(a => a === '--json').length > 1 || args.filter(a => a === '--help').length > 1 || words.length !== exp + route.arguments && !(args.includes('--help') && words.length === exp)) throw new ArtiumError('INVALID_INPUT')
  return { command: cmd, host: words[exp], help: args.includes('--help'), offline: args.includes('--help') || ver }
}

export function createSshAdapter(hosts: SshHosts, writeLog: string, executable: string = toolPaths['ssh-axi']): Adapter<unknown> {
  if (inventory.credentialSchema['x-protocol-revision'] !== 1) throw new ArtiumError('CREDENTIAL_INVALID')
  return { name: 'ssh-axi', sendsCallerData: [], argumentDependentCommands: [], executable, credentialSchema: sshProfile.credentialSchema, timeoutMs: inventory.requirements.timeoutMs, blockedFlags: [], allowedFlagValues: {}, openPassthroughs: ['exec', 'execution cancel'], sensitiveArguments: () => ({ flags: [], positions: [] }),
    validateArgs: (a, i) => { invocation(a, executable, i) },
    classify: (args, input) => classifyCommand(allSshRoutes, (a, i) => managedInvocation(a, executable) ?? (a.length === 1 && ['--version', '-v', '-V'].includes(a[0]) ? { command: 'version' } : invocation(a, executable, i)), args, input),
    async prepare() { throw new ArtiumError('TOOL_NOT_GRANTED') },
    async prepareForCaller(args, userId, input) {
      const call = invocation(args, executable, input); verifySshArtifact(executable)
      const beforeSpawn = call.offline ? undefined : hosts.dispatchGuard(userId, call.host), visible = call.offline ? [] : hosts.list(userId), selected = call.host ? visible.filter(h => h.id === call.host) : visible
      if (call.host && !call.offline && !selected.length) throw sshHostUnavailableError()
      const creds = call.command === 'doctor' && !call.offline ? sshProfile.prepare('ssh-axi', hosts.profile(userId, call.host!), writeLog, true) : { environment: {}, files: [], secrets: [] }
      return { executable: process.execPath, args: [executable, ...args], ...creds, beforeSpawn, invocation: { command: call.command, help: call.help }, trustedIpc: { revision: 1, hosts: selected }, effect: 'read', limits: { timeoutMs: inventory.requirements.timeoutMs, terminationGraceMs: 200 } }
    } }
}
