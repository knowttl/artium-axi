import { resolve } from 'node:path'
import { encode } from '@toon-format/toon'
import { commandEffectsResponseSchema, meResponseSchema, toolsResponseSchema, transferSelectionSchema, transferTool, transferWarningFor, type RunSuccess } from '../shared/cli-api.js'
import { takesInstanceFlag } from '../shared/instance-flag.js'
import { ArtiumError, errorResponse, errors, isArtiumError } from '../shared/errors.js'
import { kubernetesHostedRoutes, resolveKubernetesHostedCommand } from '../shared/kubernetes.js'
import { resolveProxmoxStream } from '../shared/proxmox-commands.js'
import { hasRestHelpFlag } from '../shared/rest-axi.js'
import { cliVersion } from '../shared/version.js'
import { commandHelp, delegatedDownloadHelp, helpCommand, isTool, validateArguments } from './help.js'
import { Client } from './http.js'
import { toolInput } from './input.js'
import { kubernetesHosted } from './kubernetes.js'
import { ManagedSession } from './managed-session.js'
import { readPassword } from './password.js'
import { proxmoxPrivateResult } from './proxmox-result.js'
import { proxmoxStream } from './proxmox-stream.js'
import { rewriteSuggestions } from './rewrite.js'
import { parseLoginResponse, readStoredSession } from './session.js'
import { shodanCommand, shodanLocalHelp } from './shodan.js'
import { sshExecution } from './ssh.js'
import { commandEffectsView, identityView, toolsView, toolView } from './views.js'

let managed: ManagedSession | undefined, failureContext = 'main'
for (const s of [process.stdout, process.stderr]) s.on('error', (e: NodeJS.ErrnoException) => { if (e.code !== 'EPIPE') throw e })
const output = (stream: 'stdout' | 'stderr', text: string) => { if (!process[stream].destroyed) managed ? managed.write(stream, text) : process[stream].write(text) }
const isInstanceName = (v: unknown): v is string => typeof v === 'string' && /^[a-z0-9][a-z0-9-]{0,31}$/.test(v), isNonNegInt = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0
const TRANSFER_OPS = transferSelectionSchema.options.map(o => o.shape.operation.value)

function parseRunSuccess(value: unknown, source: string): RunSuccess {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new ArtiumError('INVALID_RESPONSE')
  const r = value as Record<string, unknown>, hasInst = Object.hasOwn(r, 'instance'), ob = r.outputBytes as Record<string, unknown> | undefined, tr = r.truncated as Record<string, unknown> | undefined
  if (Object.keys(r).length !== (hasInst ? 8 : 7) || r.source !== source || (hasInst && !isInstanceName(r.instance)) || typeof r.stdout !== 'string' || typeof r.stderr !== 'string' || !isNonNegInt(r.exitCode) || typeof r.durationMs !== 'number' || !Number.isFinite(r.durationMs) || r.durationMs < 0 || !ob || typeof ob !== 'object' || Object.keys(ob).length !== 2 || !isNonNegInt(ob.stdout) || !isNonNegInt(ob.stderr) || !tr || typeof tr !== 'object' || Object.keys(tr).length !== 2 || typeof tr.stdout !== 'boolean' || typeof tr.stderr !== 'boolean') throw new ArtiumError('INVALID_RESPONSE')
  return r as unknown as RunSuccess
}
const instanceAdvice = (e: unknown, instance?: string): unknown => instance === undefined || !(e instanceof ArtiumError) || e.code !== 'INVALID_INPUT' ? e : Object.assign(e, { next: `${e.next} If the server does not support --instance, upgrade it to a version that supports named tool instances.` })

const commandEffects = (client: Client, tool: string) => client.authenticated(`/v1/tools/${tool}/commands`, 'GET').then(r => { const p = commandEffectsResponseSchema.safeParse(r); if (!p.success || p.data.tool !== tool) throw new ArtiumError('INVALID_RESPONSE'); return p.data.commands }, (e: unknown) => { if (e instanceof ArtiumError && e.code === 'NOT_FOUND') return undefined; throw e })
function emitRunResult(response: unknown, tool: string, client: Client, forwarded?: string[], instance?: string) {
  const data = parseRunSuccess(response, tool), { stdout, stderr, exitCode, truncated } = data
  if (truncated.stdout || truncated.stderr) output('stderr', `artium-axi: output truncated (${['stdout', 'stderr'].filter(s => truncated[s as keyof typeof truncated]).join(', ')}).\n`)
  if (forwarded) {
    failureContext = 'rewriteSuggestions'
    const firstFlag = forwarded.findIndex(a => a.startsWith('-')), qualify = tool === 'falcon-axi' || tool === 'ado-axi'
    const inv = tool === 'unifi-axi' || tool === 'proxmox-axi' || qualify ? { command: forwarded.slice(0, firstFlag < 0 ? forwarded.length : firstFlag).join(' ') || 'home', help: forwarded.includes('--help'), ...(qualify ? { instance: data.instance ?? instance } : {}) } : undefined
    output('stdout', rewriteSuggestions(stdout, tool, truncated.stdout, inv)); output('stderr', rewriteSuggestions(stderr, tool, truncated.stderr, inv))
  } else { output('stdout', stdout); output('stderr', stderr) }
  if (exitCode !== 0 && client.requestId) output('stderr', `${stderr && !stderr.endsWith('\n') ? '\n' : ''}artium-axi: request_id ${client.requestId}\n`)
  process.exitCode = exitCode
}

async function resolveDiscoveryInstance(client: Client, tool: string, instance: string): Promise<boolean> {
  const data = parseRunSuccess(await client.authenticated(`/v1/tools/${tool}/run`, 'POST', { args: ['--help'], instance }).catch(e => { throw instanceAdvice(e, instance) }), tool)
  if (data.exitCode === 0) return true
  output('stdout', data.stdout); output('stderr', data.stderr); process.exitCode = data.exitCode; return false
}

async function main(args: string[]) {
  const instAt = args[0] === '--managed-session' ? 1 : 0; let instance: string | undefined
  if (args[instAt] === '--instance') { if (!isInstanceName(args[instAt + 1])) throw new ArtiumError('INVALID_INPUT', 'Expected --instance <name> before the tool name.', 'Use artium-axi --instance <name> <tool> <args>.'); instance = args[instAt + 1]; args = [...args.slice(0, instAt), ...args.slice(instAt + 2)] }
  if (args.length === 2 && args.includes('--managed-session') && args.includes('--help')) { output('stdout', commandHelp('managed-session')); return }
  const managedMode = args[0] === '--managed-session', localArgs = managedMode ? args.slice(1) : args
  validateArguments(localArgs[0] === '--help' ? localArgs.slice(1) : localArgs, localArgs[0] === '--help')
  if (managedMode) args = args.slice(1)
  const k8sGroup = args.slice(1).find(a => a !== '--json')
  if (instance !== undefined && (!isTool(args[0]) || !takesInstanceFlag(args[0]) || (args[0] === 'proxmox-axi' && args[1] === 'result') || (args[0] === 'kubernetes-axi' && (k8sGroup === 'tunnel' || k8sGroup === 'credential')) || (args[0] === 'shodan-axi' && args[1] === 'radar'))) throw new ArtiumError('INVALID_INPUT', '--instance applies only to tool runs that support named instances.', 'Run the command without --instance.')
  if (args.length === 1 && ['--version', '-v', '-V'].includes(args[0])) { output('stdout', `${cliVersion}\n`); return }
  const prefixHelp = args[0] === '--help'; if (prefixHelp) args = args.slice(1)
  const command = args[0], createClient = () => new Client(process.env, managed), help = helpCommand(prefixHelp ? [...args, '--help'] : args, prefixHelp)
  if (prefixHelp && !help) throw new ArtiumError('INVALID_INPUT', undefined, 'Use artium-axi --help for commands.')
  if (command === 'shodan-axi' && await shodanLocalHelp(args.slice(1), createClient, output)) return

  const toolWords = args.slice(1).filter(a => !['--json', '--full', '--help', '-h'].includes(a)), toolHasHelp = command === 'rest-axi' ? hasRestHelpFlag(args.slice(1)) : args.slice(1).some(a => a === '--help' || a === '-h')
  const toolDiscovery = isTool(command) && (prefixHelp || !toolWords.length || toolHasHelp || toolWords[0] === 'help' || (toolWords.length === 1 && (toolWords[0] === 'commands' || toolWords[0] === 'home')))
  const scopedHelp = toolDiscovery || Boolean(help && ['home', 'tools', 'tools show', 'download'].includes(help))
  if (help && !scopedHelp) { output('stdout', commandHelp(help)); return }
  if (managedMode) {
    if (['passwd', 'logout', 'setup', 'update', 'session-context', 'admin', 'account'].includes(args[0])) throw new ArtiumError('INVALID_INPUT', 'This command is unavailable in managed session mode.', 'The caller manages session persistence, password changes and revocation.')
    try { managed = await ManagedSession.read(args[0] === 'login') } catch (e) { if (help !== 'download' || !isArtiumError(e) || e.code !== 'INVALID_INPUT') throw e; output('stdout', commandHelp(help)); return }
  }
  if (scopedHelp && (managed || readStoredSession()?.session.delegated)) {
    const client = createClient(), delegated = managed ? 'delegation' in meResponseSchema.parse(await client.authenticated('/v1/me', 'GET')) : client.sessions.read()?.delegated
    if (delegated) {
      const { tools } = toolsResponseSchema.parse(await client.authenticated('/v1/tools', 'GET')); if (tools.some(t => t.commands === undefined)) throw new ArtiumError('INVALID_RESPONSE')
      const dlOp = toolDiscovery ? TRANSFER_OPS.find(op => transferTool(op) === command && op === (toolWords[0] === 'help' ? toolWords.slice(1) : toolWords).join(' ')) : undefined, isRootDisc = !toolWords.length || (toolWords.length === 1 && ['commands', 'home', 'help'].includes(toolWords[0]))
      if (instance !== undefined && toolDiscovery && (dlOp || isRootDisc) && !await resolveDiscoveryInstance(client, command, instance)) return
      if (help === 'download' || dlOp) { const ops = TRANSFER_OPS.filter(op => tools.some(t => t.name === transferTool(op) && t.commands?.includes(op))); if (dlOp && !ops.includes(dlOp)) throw new ArtiumError('DELEGATED_SCOPE_DENIED'); output('stdout', delegatedDownloadHelp(ops)); return }
      const name = toolDiscovery ? command : help === 'tools show' ? args.slice(2).find(isTool) : undefined
      if (name) {
        const tool = tools.find(t => t.name === name)
        if (toolDiscovery && !prefixHelp && !isRootDisc) {
          const hostedArgs = args.slice(1).map(a => a === '-h' ? '--help' : a)
          if (name === 'proxmox-axi' && hostedArgs[0] === 'result') { if (!tool?.commands?.includes('result take')) throw new ArtiumError('DELEGATED_SCOPE_DENIED'); await proxmoxPrivateResult(() => client, hostedArgs, t => output('stdout', t)); return }
          if (name === 'proxmox-axi' && hostedArgs[0] === 'stream') {
            if (!tool) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
            const st = resolveProxmoxStream(hostedArgs)
            if (st.separator < 0 && st.options.includes('--help')) { if (st.options.includes('limits') && !tool.commands?.includes('stream limits')) throw new ArtiumError('DELEGATED_SCOPE_DENIED'); output('stdout', toolView({ ...tool, commands: tool.commands?.filter(c => c === 'stream limits' || /^(transfer|duplex) /.test(c)) })); return }
            if (!st.route || !tool.commands?.includes(st.route.command)) throw new ArtiumError('DELEGATED_SCOPE_DENIED')
            await proxmoxStream(() => client, hostedArgs, output, instance); return
          }
          const hosted = name === 'kubernetes-axi' ? resolveKubernetesHostedCommand(hostedArgs) : undefined
          if (hosted && kubernetesHostedRoutes.some(r => r.command === hosted)) { if (!tool?.commands?.includes(hosted)) throw new ArtiumError('DELEGATED_SCOPE_DENIED'); await kubernetesHosted(hostedArgs, () => client, (t, s = 'stdout') => output(s, t), tool.commands, instance); return }
          emitRunResult(await client.authenticated(`/v1/tools/${name}/run`, 'POST', { args: args.slice(1), ...(instance === undefined ? {} : { instance }) }).catch(e => { throw instanceAdvice(e, instance) }), name, client); return
        }
        if (!tool) throw new ArtiumError('TOOL_NOT_GRANTED')
        const effects = help === 'tools show' ? await commandEffects(client, tool.name) : undefined
        output('stdout', args.includes('--json') ? JSON.stringify({ tool: tool.name, commands: tool.commands, ...(effects ? { commandEffects: effects } : {}) }) + '\n' : toolView(tool) + commandEffectsView(effects))
      } else output('stdout', toolsView(tools))
      return
    }
  }
  if (help) { output('stdout', commandHelp(help)); return }
  if (!args.length) output('stdout', `bin: ${JSON.stringify(resolve(process.argv[1]))}\ndescription: Run managed upstream tools through one local sign-in.\n`)
  if (command === 'session-context') { output('stdout', await (await import('./session-context.js')).sessionContext()); return }
  if (command === 'update') { output('stdout', await (await import('./update.js')).update()); return }
  if (command === 'download') { await (await import('./download.js')).download(args.slice(1), t => output('stdout', t), managed); return }
  if (command === 'token') { await (await import('./token.js')).tokenCommand(args.slice(1), t => output('stdout', t), managed); return }
  if (command === 'admin') { await (await import('./admin/index.js')).adminCommand(args.slice(1), output, managed); return }
  if (command === 'account') { await (await import('./account.js')).accountCommand(args.slice(1), output, managed); return }
  if (command === 'setup') { output('stdout', await (await import('./setup.js')).setup(args.slice(1))); return }
  if (command === 'doctor') { if (args.length !== 1) throw new ArtiumError('INVALID_INPUT', undefined, 'Use artium-axi doctor.'); const { doctor } = await import('./doctor.js'); await (managed ? doctor(d => new Client(process.env, managed, d), t => output('stdout', t)) : doctor()); return }
  if (command === 'login' || command === 'passwd') { await handleAuth(command, args.slice(1), createClient); return }
  if (command === 'logout') {
    if (args.length !== 1) throw new ArtiumError('INVALID_INPUT')
    const client = new Client(), verified = await client.sessions.locked(async () => { let s; try { s = client.sessions.read() } catch { return false } finally { client.sessions.remove() }; if (!s) return true; if (s.status === 'password-change-required') return false; try { await client.request('/v1/auth/logout', 'POST', undefined, s.refreshToken); return true } catch { return false } })
    output('stdout', `status: logged-out\nremoteRevocation: ${verified ? 'verified' : 'unverified'}\n${verified ? '' : 'next: Remote revocation is unverified. The local tokens were removed.\n'}`); return
  }

  const home = !args.length, listing = command === 'tools', whoami = command === 'whoami', detail = listing && args[1] === 'show' && (args.length === 3 || args.length === 4 && args[3] === '--json') && isTool(args[2]), fwd = args.slice(1)
  if (!home && (listing || whoami ? !detail && args.length !== 1 : !isTool(command))) throw new ArtiumError('INVALID_INPUT', 'Unknown command, argument or flag.', 'Use artium-axi --help for commands or artium-axi <command> --help for valid flags.')
  if (command === 'ssh-axi' && await sshExecution(fwd, createClient, t => output('stdout', t))) return
  if (command === 'kubernetes-axi' && instance !== undefined && fwd.includes('--help') && fwd.every(a => a === '--help' || a === '--json') && !await resolveDiscoveryInstance(createClient(), command, instance)) return
  if (command === 'kubernetes-axi' && await kubernetesHosted(fwd, createClient, (t, s = 'stdout') => output(s, t), undefined, instance)) return
  if (command === 'proxmox-axi' && (await proxmoxPrivateResult(createClient, fwd, t => output('stdout', t)) || await proxmoxStream(createClient, fwd, output, instance))) return
  if (command === 'shodan-axi' && await shodanCommand(fwd, createClient, output, e => instanceAdvice(e, instance), instance, managed)) return

  const input = home || listing || whoami ? undefined : { ...await toolInput(command!, fwd), ...(instance === undefined ? {} : { instance }) }, client = createClient(), homeSession = home && !managed ? client.sessions.read() : undefined
  if (home && !managed && !homeSession) throw new ArtiumError('TOKEN_INVALID', undefined, 'Run artium-axi login --username <username> --password-stdin.')
  const [result, homeTools] = (await Promise.allSettled([client.authenticated(home || whoami ? '/v1/me' : `/v1/tools${listing ? '' : `/${command}/run`}`, home || listing || whoami ? 'GET' : 'POST', input, homeSession), home ? client.authenticated('/v1/tools', 'GET', undefined, homeSession) : undefined])).map(r => { if (r.status === 'rejected') throw instanceAdvice(r.reason, instance); return r.value })
  if (home || whoami) { const p = meResponseSchema.safeParse(result); if (!p.success) throw new ArtiumError('INVALID_RESPONSE'); let view = identityView(p.data, client.serverUrl); if (home) { const t = toolsResponseSchema.safeParse(homeTools); if (!t.success) throw new ArtiumError('INVALID_RESPONSE'); view += toolsView(t.data.tools) }; output('stdout', view) }
  else if (listing) { const p = toolsResponseSchema.safeParse(result); if (!p.success) throw new ArtiumError('INVALID_RESPONSE'); if (detail) { const tool = p.data.tools.find(t => t.name === args[2]); if (!tool) throw new ArtiumError('TOOL_NOT_GRANTED', 'The tool is not available to your account.', 'Ask an administrator to check your role assignments and enabled tools.'); const e = await commandEffects(client, tool.name); output('stdout', args[3] === '--json' ? JSON.stringify({ tool: tool.name, ...(tool.commands ? { commands: tool.commands } : {}), ...(e ? { commandEffects: e } : {}) }) + '\n' : toolView(tool) + commandEffectsView(e)) } else output('stdout', toolsView(p.data.tools)) }
  else emitRunResult(result, command!, client, fwd, instance)
}

async function handleAuth(command: 'login' | 'passwd', rem: string[], createClient: () => Client) {
  if (command === 'login' && ((rem.length === 1 && rem[0] === '--token-stdin') || (!rem.length && process.env.ARTIUM_AXI_TOKEN !== undefined))) {
    if (managed && process.env.ARTIUM_AXI_TOKEN !== undefined) throw new ArtiumError('INVALID_INPUT', 'Token environment values are refused in managed mode.')
    const client = createClient(), signIn = async () => {
      if (!managed) { const cur = client.sessions.read(); if (cur && !cur.delegated) throw new ArtiumError('INVALID_INPUT', 'A full session already exists in this configuration directory.', 'Use a separate XDG_CONFIG_HOME for the delegated session.') }
      const token = rem.length ? await readPassword(true) : process.env.ARTIUM_AXI_TOKEN!; if (!/^artd_[A-Za-z0-9_-]{43}$/.test(token)) throw new ArtiumError('INVALID_INPUT')
      managed?.protect(token); const data = parseLoginResponse(await client.request('/v1/auth/delegated', 'POST', { token })); if (!data || data.status !== 'authenticated') throw new ArtiumError('INVALID_RESPONSE')
      if (managed) await managed.emit(client.serverUrl, data); else { client.sessions.write(data, undefined, true); client.sessions.writeClientConfig(client.caFile) }
    }
    await (managed ? signIn() : client.sessions.locked(signIn)); output('stdout', 'status: authenticated\nnext: artium-axi tools\n'); return
  }
  if (managed && process.env.ARTIUM_AXI_PASSWORD !== undefined) throw new ArtiumError('INVALID_INPUT', 'Password environment values are refused in managed mode.', 'Unset ARTIUM_AXI_PASSWORD; use --password-stdin for local sign-in or --sso.')
  if (command === 'login' && rem.length === 1 && rem[0] === '--sso') { await (await import('./device.js')).ssoLogin(createClient(), managed); return }
  let stdin = false, passwordFile: string | undefined, username: string | undefined, invalid = false
  for (let i = 0; i < rem.length; i++) {
    if (rem[i] === '--username' && command === 'login' && username === undefined) username = rem[++i]
    else if (rem[i] === '--password-stdin' && !stdin && passwordFile === undefined) stdin = true
    else if (rem[i] === '--password-file' && !stdin && passwordFile === undefined) passwordFile = rem[++i]
    else invalid = true
  }
  if (invalid || (command === 'login' && !username) || (rem.includes('--password-file') && !passwordFile)) throw new ArtiumError('INVALID_INPUT', 'Invalid sign-in arguments. Password arguments are refused.', command === 'login' ? 'Use artium-axi login --sso or artium-axi login --username <username> --password-stdin|--password-file <path>.' : 'Use artium-axi passwd --password-stdin|--password-file <path>.')
  const client = createClient()
  if (command === 'login') {
    if (managed && !stdin && passwordFile === undefined) throw new ArtiumError('INVALID_INPUT', 'Managed login requires protected password input.', 'Use --password-stdin with inherited stdin; unset ARTIUM_AXI_PASSWORD. Password arguments and environment values are refused.')
    const password = passwordFile !== undefined ? (await import('./secrets.js')).readPrivateSecretFile(passwordFile) : await readPassword(stdin, 'ARTIUM_AXI_PASSWORD')
    managed?.protect(password)
    const signIn = async () => { const data = parseLoginResponse(await client.request('/v1/auth/login', 'POST', { username, password })); if (!data) throw new ArtiumError('INVALID_RESPONSE'); if (managed) await managed.emit(client.serverUrl, data); else { client.sessions.write(data); client.sessions.writeClientConfig(client.caFile) }; return data }
    if ((await (managed ? signIn() : client.sessions.locked(signIn))).status === 'password-change-required') throw new ArtiumError('PASSWORD_CHANGE_REQUIRED')
    output('stdout', 'status: authenticated\nnext: artium-axi tools\n')
  } else {
    await client.changePassword(async s => {
      const newPassword = passwordFile !== undefined ? (await import('./secrets.js')).readPrivateSecretFile(passwordFile) : await readPassword(stdin)
      const currentPassword = s.status === 'authenticated' ? await readPassword(false, 'ARTIUM_AXI_CURRENT_PASSWORD') : undefined
      return { newPassword, ...(currentPassword === undefined ? {} : { currentPassword }) }
    })
    output('stdout', 'status: password-changed\nnext: artium-axi login --username <username> --password-stdin\n')
  }
}

function printError(error: unknown, args: string[]) {
  const cls = [TypeError, SyntaxError, RangeError, ReferenceError, URIError, EvalError, Error].find(c => error instanceof c)?.name ?? 'NonError'
  const res = errorResponse(isArtiumError(error) ? error : new ArtiumError('INTERNAL_ERROR', `The CLI failed locally (${cls} in ${failureContext}).`, 'Report the error class and function to the CLI maintainer. Check the previous call outcome before retrying.'), '')
  if (args[0] === 'download' || (args[0] === '--managed-session' && args[1] === 'download')) { const op = args.indexOf('--operation'); output('stdout', `warning: ${JSON.stringify(transferWarningFor(op >= 0 ? args[op + 1] ?? '' : ''))}\n`) }
  output('stdout', `error:\n${Object.entries(res.error).filter(([k, v]) => k !== 'requestId' || v).map(([k, v]) => k === 'recovery' ? `  recovery:\n${encode(v).split('\n').map(l => '    ' + l).join('\n')}` : `  ${k}: ${JSON.stringify(v)}`).join('\n')}\n`)
  process.exitCode = errors[res.error.code].exitCode
}
export async function runCli(args = process.argv.slice(2)): Promise<void> {
  try { try { await main(args) } catch (e) { printError(e, args) }; try { managed?.flush() } catch { managed = undefined; printError(new ArtiumError('SECRET_IN_OUTPUT'), args) } } finally { managed = undefined; failureContext = 'main' }
}
