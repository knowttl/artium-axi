import { decode, encode } from '@toon-format/toon'
import { discoveryHelp } from '../../shared/discovery-help.js'
import { ArtiumError } from '../../shared/errors.js'
import type { RunnerResult } from '../runner/runner.js'
import type { PreparedCall } from './types.js'
import { hostedGhOutput } from './gh-output.js'
import { rewriteGhSuggestions } from '../../shared/gh-suggestions.js'
import { writeGrantsApply } from '../../shared/write-grants.js'
import falcon from '../../../tools/inventories/falcon-axi.json' with { type: 'json' }
import kubernetes from '../../../tools/inventories/kubernetes-axi.json' with { type: 'json' }
import ssh from '../../../tools/inventories/ssh-axi.json' with { type: 'json' }
import proxmox from '../../../tools/inventories/proxmox-axi.json' with { type: 'json' }
import shodan from '../../../tools/inventories/shodan-axi.json' with { type: 'json' }

const adoHelpStart = 'Dedicated write commands require ADO_AXI_WRITES=1 for this run.'
const falconAdmitted = new Set(falcon.commands.map(e => e.command))
const serialize = (json: boolean, doc: unknown) => (json ? JSON.stringify(doc) : encode(doc)) + '\n'
const parseDoc = (t: string) => { const json = t.trimStart().startsWith('{'); return { json, doc: (json ? JSON.parse(t) : decode(t)) as Record<string, unknown> } }
const rewriteOpt = (out: string, trunc: boolean, fn: (d: Record<string, unknown>) => unknown | undefined) => { if (trunc || !out) return out; try { const { json, doc } = parseDoc(out), n = fn(doc); return n === undefined ? out : serialize(json, n) } catch { return out } }

export function hostedStatus(tool: string, invocation: PreparedCall['invocation'], result: RunnerResult): RunnerResult {
  if (tool === 'shodan-axi' && invocation && (invocation.help || invocation.command === 'home') && result.exitCode === 0) {
    if (result.truncated.stdout || result.truncated.stderr) throw new ArtiumError('INVALID_RESPONSE')
    try {
      const { json, doc } = parseDoc(result.stdout), cmd = `artium-axi shodan-axi${invocation.command === 'home' ? '' : ' ' + invocation.command}`
      if (invocation.help) return { ...result, stdout: serialize(json, { command: cmd, flags: shodan.commands.find(r => (r.command || 'home') === invocation.command)?.flags, commands: invocation.command === 'home' ? shodan.discovery.commands : [], help: [discoveryHelp('shodan-axi')] }) }
      doc.bin = cmd; doc.help = ['Run `artium-axi shodan-axi info` or `artium-axi shodan-axi account profile` to inspect account information.']; return { ...result, stdout: serialize(json, doc) }
    } catch { throw new ArtiumError('INVALID_RESPONSE') }
  }
  if (tool === 'proxmox-axi' && invocation?.help && result.exitCode === 0) {
    const route = proxmox.commands.find(r => r.command === invocation.command)
    return { ...result, stdout: serialize(result.stdout.trimStart().startsWith('{'), { command: `artium-axi proxmox-axi${invocation.command === 'home' ? '' : ' ' + invocation.command}`, flags: route?.flags ?? { help: 'boolean', format: 'value' }, commands: invocation.command === 'home' ? proxmox.discovery.commands : proxmox.commands.filter(r => r.command.startsWith(invocation.command + ' ')).map(r => r.command), help: [discoveryHelp('proxmox-axi')] }) }
  }
  if (tool === 'proxmox-axi' && invocation && invocation.command !== 'version' && result.stdout) {
    if (result.truncated.stdout) throw new ArtiumError('INVALID_RESPONSE')
    try {
      const { json, doc } = parseDoc(result.stdout); delete doc.credential
      const code = doc.error && typeof doc.error === 'object' && 'code' in doc.error ? doc.error.code : undefined
      if (code === 'AUTH_SESSION_REQUIRED') doc.help = ['This operation forbids API tokens. Ask an administrator to configure an authorized username/password credential for automatic sign-in.', 'TFA accounts cannot sign in automatically; use an API token for operations that permit tokens.']
      if (code === 'AUTH_REQUIRED' || code === 'AUTH_SESSION_INVALID') doc.help = ['Artium manages Proxmox sign-in. Ask an administrator to verify the stored credential; users have no separate Proxmox login.', 'The operation was not retried. Never replay a consumed write confirmation; reconcile its durable journal before further action.']
      result = { ...result, stdout: serialize(json, doc) }
    } catch { throw new ArtiumError('INVALID_RESPONSE') }
  }
  if (tool === 'ssh-axi' && invocation && result.exitCode === 0) {
    if (result.truncated.stdout || result.truncated.stderr) throw new ArtiumError('INVALID_RESPONSE')
    if (invocation.help && ssh.managedCommands.some(r => r.command === invocation.command)) return result
    try {
      const { json, doc } = parseDoc(result.stdout)
      if (invocation.help) { const r = ssh.commands.find(x => x.command === invocation.command)!; return { ...result, stdout: serialize(json, { command: `artium-axi ssh-axi${r.command === 'home' ? '' : ' ' + r.command}`, flags: r.flags, commands: r.command === 'home' ? ssh.discovery.commands : [], help: [discoveryHelp('ssh-axi')] }) } }
      if (Array.isArray(doc.help)) doc.help = ['artium-axi ssh-axi host show <host>', 'artium-axi ssh-axi doctor <host>']
      return { ...result, stdout: serialize(json, doc) }
    } catch { if (/^\d+\.\d+\.\d+\s*$/.test(result.stdout)) return result; throw new ArtiumError('INVALID_RESPONSE') }
  }
  if (tool === 'kubernetes-axi' && invocation && !invocation.help && result.exitCode === 0 && (invocation.command.startsWith('prepare -- ') || invocation.command === 'preview')) {
    const rw = (d: Record<string, unknown>) => Array.isArray(d.help) ? (d.help = d.help.map(v => typeof v === 'string' ? v.replace(/^kubernetes-axi (?=preview |confirm )/, 'artium-axi kubernetes-axi ') : v), d) : undefined
    return { ...result, stdout: rewriteOpt(result.stdout, result.truncated.stdout, rw), stderr: rewriteOpt(result.stderr, result.truncated.stderr, rw) }
  }
  if (tool === 'kubernetes-axi' && invocation?.help) {
    const wf = /^(?:prepare|server-dry-run) -- (.+)$/.exec(invocation.command), route = kubernetes.commands.find(r => r.command === invocation.command) ?? (wf ? kubernetes.writeCommands.find(r => r.command === wf[1]) : undefined) ?? kubernetes.workflows.find(w => w.command === invocation.command)
    if (!route) throw new ArtiumError('INVALID_RESPONSE')
    const cmd = `artium-axi kubernetes-axi${invocation.command === 'home' ? '' : ' ' + invocation.command}`, usage = 'usage' in route ? 'artium-axi kubernetes-axi ' + route.usage : cmd + ' [flags]'
    const rw = (d: Record<string, unknown>) => Array.isArray(d.flags) && (typeof d.command === 'string' || Array.isArray(d.commands)) ? { command: cmd, usage, effect: route.effect, flags: route.flags, commands: route.command === 'home' ? kubernetes.discovery.commands : [], examples: [cmd + ' --help'], help: [discoveryHelp('kubernetes-axi')] } : undefined
    return { ...result, stdout: rewriteOpt(result.stdout, result.truncated.stdout, rw), stderr: rewriteOpt(result.stderr, result.truncated.stderr, rw) }
  }
  // Installed clients recognise the overview by its 0.5 first line, and showSecrets is not offered here.
  if (tool === 'ado-axi' && invocation?.help) return { ...result, stdout: result.stdout.replace(/^Writes follow the Azure DevOps account's permissions\. [^\n]*/, adoHelpStart).replaceAll(' unless the profile sets showSecrets, including with --full.', ', including with --full.') }
  if (tool === 'gh-axi') { const out = hostedGhOutput(invocation, result); return { ...out, stdout: rewriteGhSuggestions(out.stdout, invocation, out.truncated.stdout), stderr: rewriteGhSuggestions(out.stderr, invocation, out.truncated.stderr) } }
  if (!invocation || invocation.help || !(['home', 'auth status'].includes(invocation.command) || tool === 'falcon-axi' && invocation.command === 'scopes' || tool === 'kubernetes-axi' && invocation.command === 'doctor')) return result
  if (result.truncated.stdout || result.truncated.stderr) throw new ArtiumError('INVALID_RESPONSE', 'The hosted status output was truncated.')
  if (!result.stdout) return result
  try {
    const { json, doc } = parseDoc(result.stdout)
    if (tool === 'falcon-axi') {
      const posture = 'Reads are available. Search start/stop, host usb, identity activity, identity rule create and delete, identity traffic-exclusion remove, malquery search and rtr run require exact administrator grants, and rtr run also requires native profile rtr.enabled and obeys command restrictions, ' + writeGrantsApply + '. RTR execution always requires --execute with exact --confirm device:command. Raw write and identity graphql mutations need no administrator grant. Identity Protection GraphQL queries and mutations require the vendor-labelled Identity Protection GraphQL:write scope.'
      if (invocation.command === 'scopes') {
        if (!Array.isArray(doc.scopes)) throw new Error('Invalid scope matrix')
        doc.scopes = doc.scopes.flatMap((row: Record<string, unknown>) => { if (typeof row.commands !== 'string') throw new Error('Invalid scope commands'); const cmds = row.commands.split(', ').filter(c => falconAdmitted.has(c)); return cmds.length ? [{ ...row, commands: cmds.join(', ') }] : [] })
        doc.posture = posture; doc.member_cid_token_scope = 'Additional Flight Control permissions may be required for the saved member CID; verify with your tenant administrator.'
        doc.help = ['Grant the listed scopes in the Falcon console under Support and resources > API clients and keys.', 'Identity Protection GraphQL:write is needed even to read identity data, and also permits identity graphql mutations.', 'Some read scopes require the corresponding Falcon product licence.']
      } else if (Object.hasOwn(doc, 'scopes')) doc.scopes = posture
    }
    const refs = new Map<string, string>(), rep = (v: unknown, k: string) => { if (typeof v === 'string' && v.length > k.length) refs.set(v, k); return k }
    const srcKind = (v: unknown): unknown => {
      if (typeof v === 'string') { const m = /^(env|file|stored):(.+)$/.exec(v); if (m) { const k = m[1] === 'stored' ? 'file' : m[1]; rep(m[2], k); return rep(v, k) } return v === 'stored' ? 'file' : v }
      if (v && typeof v === 'object') { const r = v as Record<string, unknown>; if (Object.hasOwn(r, 'env')) return rep(r.env, 'env'); if (Object.hasOwn(r, 'file')) return rep(r.file, 'file'); if (Object.hasOwn(r, 'stored')) return 'file'; throw new Error('Unknown secret source') }
      return v
    }
    for (const f of ['config', 'configPath', 'credential_path']) { rep(doc[f], 'file'); delete doc[f] }
    if (Object.hasOwn(doc, 'bin')) doc.bin = rep(doc.bin, `artium-axi ${tool}`)
    if (doc.setup && typeof doc.setup === 'object') doc.setup = 'Managed by artium.'
    for (const f of ['source', 'bind_password_source', 'client_secret_source', 'apiKey', 'accessKey', 'secretKey', 'tokenSource', 'secretSource']) if (Object.hasOwn(doc, f)) doc[f] = srcKind(doc[f])
    if (doc.secrets && typeof doc.secrets === 'object') for (const f of Object.keys(doc.secrets)) (doc.secrets as Record<string, unknown>)[f] = srcKind((doc.secrets as Record<string, unknown>)[f])
    if (tool === 'awx-axi' && doc.auth && typeof doc.auth === 'object') { const a = doc.auth as Record<string, unknown>; if (typeof a.source === 'string' && a.source !== 'none') a.source = rep(a.source, /^[A-Za-z_][A-Za-z0-9_]*$/.test(a.source) && !['file', 'stored'].includes(a.source) ? 'env' : 'file') }
    if (Array.isArray(doc.sources)) for (const s of doc.sources as Record<string, unknown>[]) { if (Object.hasOwn(s, 'source')) s.source = srcKind(s.source); if (Object.hasOwn(s, 'location')) { s.kind = srcKind(s.kind); rep(s.location, s.kind === 'env' ? 'env' : 'file'); delete s.location } }
    const sorted = [...refs].sort((a, b) => b[0].length - a[0].length), sanitize = (t: string) => { for (const [r, k] of sorted) t = t.replaceAll(r, k); return t }
    for (const owner of [doc, ...(tool === 'vectra-axi' && doc.live && typeof doc.live === 'object' ? [doc.live as Record<string, unknown>] : [])]) for (const f of ['error', 'help']) if (Object.hasOwn(owner, f)) owner[f] = JSON.parse(JSON.stringify(owner[f], (_, v: unknown) => typeof v === 'string' ? sanitize(v) : v))
    return { ...result, stdout: serialize(json, doc), stderr: sanitize(result.stderr) }
  } catch { throw new ArtiumError('INVALID_RESPONSE', 'The hosted status output is invalid.') }
}
